import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import dns from 'node:dns';
import { MongoClient, ObjectId } from 'mongodb';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import Stripe from 'stripe';
import { betterAuth } from 'better-auth';
import { mongodbAdapter } from '@better-auth/mongo-adapter';
import { toNodeHandler, fromNodeHeaders } from 'better-auth/node';

const dnsServers = process.env.MONGODB_DNS_SERVERS?.split(',').map((server) => server.trim()).filter(Boolean);
if (dnsServers?.length) {
    try {
        dns.setServers(dnsServers);
    } catch {
        // Ignore an invalid override and fall back to the system resolver.
    }
}

const stripe = process.env.STRIPE_SECRET_KEY ? new Stripe(process.env.STRIPE_SECRET_KEY) : null;

const app = express();
const port = process.env.PORT || 5000;

// middleware
// The web client sends credentialed requests, so the origin must be echoed
// explicitly instead of using the wildcard CORS default.
const allowedOrigins = new Set(
    ['http://localhost:3000', 'http://localhost:3001', process.env.CLIENT_URL ?? '']
        .flatMap((value) => String(value).split(','))
        .map((value) => value.trim())
        .filter(Boolean),
);

app.use(cors({
    origin(origin, callback) {
        if (!origin || allowedOrigins.has(origin)) return callback(null, true);
        return callback(null, false);
    },
    credentials: true,
}));
app.use(cookieParser());

// ---------- MongoDB ----------
// Prefer an explicit MONGODB_URI; otherwise build it from the same env keys the
// Next.js BetterAuth instance uses so both services share one database.
const mongoUri = process.env.MONGODB_URI?.trim() || (() => {
    const user = process.env.DB_USER || process.env.MONGODB_CLIENT || '';
    const pass = process.env.DB_PASSWORD || process.env.MONGODB_PASS || '';
    const protocol = process.env.MONGODB_PROTOCOL || 'mongodb+srv';
    const host = process.env.MONGODB_HOST || 'cluster0.vyznij5.mongodb.net';
    return `${protocol}://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}/`;
})();
const client = new MongoClient(mongoUri);

export async function connectToMongoDB() {
    try {
        await client.connect();
        console.log("You successfully connected to MongoDB!");
        return client;
    } catch (err) {
        console.dir(err);
        return client;
    }
}

const connectedClient = await connectToMongoDB();
const database = connectedClient.db(process.env.MONGODB_DB || "FixNest");
const users = database.collection("users");
const services = database.collection("services");
const bookings = database.collection("bookings");
const payments = database.collection("payments");

// A payment must never be recorded twice, even if the Stripe webhook and the
// success-page verification race each other.
try {
    await payments.createIndex({ stripeSessionId: 1 }, { unique: true, sparse: true });
    // One successful checkout per booking, even if two sessions are created.
    await payments.createIndex({ bookingId: 1 }, { unique: true, sparse: true });
} catch (error) {
    console.warn('[db] Could not create payment uniqueness indexes:', error.message);
}

function isValidHttpUrl(value) {
    try {
        const url = new URL(String(value));
        return url.protocol === 'http:' || url.protocol === 'https:';
    } catch {
        return false;
    }
}

function toObjectId(value) {
    try {
        return new ObjectId(value);
    } catch {
        return null;
    }
}

// Atomic guard against two active requests for the same customer + service.
// `activeKey` is only present while a booking is active, so completed,
// cancelled and rejected bookings never block a new request.
const ACTIVE_BOOKING_STATUSES = ['requested', 'accepted', 'in-progress'];
const ACTIVE_BOOKING_INDEX = 'unique_active_booking_per_customer_service';
const LEGACY_ACTIVE_BOOKING_INDEX = 'customerEmail_1_serviceId_1_activeKey_1';
try {
    await bookings.updateMany(
        { status: { $in: ACTIVE_BOOKING_STATUSES } },
        { $set: { activeKey: 'active' } },
    );
    await bookings.updateMany(
        { status: { $nin: ACTIVE_BOOKING_STATUSES } },
        { $unset: { activeKey: '' } },
    );

    // A plain sparse index still indexes finished bookings as activeKey: null
    // because customerEmail and serviceId are present. That made completing a
    // second booking for the same customer + service fail with E11000. Use a
    // partial unique index that only covers active bookings.
    const indexes = await bookings.indexes();
    const legacyIndex = indexes.find((index) => index.name === LEGACY_ACTIVE_BOOKING_INDEX);
    if (legacyIndex && !legacyIndex.partialFilterExpression) {
        await bookings.dropIndex(LEGACY_ACTIVE_BOOKING_INDEX);
    }

    await bookings.createIndex(
        { customerEmail: 1, serviceId: 1 },
        {
            name: ACTIVE_BOOKING_INDEX,
            unique: true,
            partialFilterExpression: { activeKey: { $exists: true } },
        },
    );
} catch (error) {
    console.warn('[db] Could not create active booking index:', error.message);
}

await migrateLegacyBookingStatuses();

async function migrateLegacyBookingStatuses() {
    const legacyStatuses = ['approved', 'quoted', 'quote-accepted'];
    const legacy = await bookings.find({
        $or: [
            { status: { $in: legacyStatuses } },
            { 'statusHistory.status': { $in: legacyStatuses } },
        ],
    }).toArray();
    if (!legacy.length) return;

    const mapStatus = (status) => legacyStatuses.includes(status) ? 'accepted' : status;
    for (const booking of legacy) {
        const updates = { updatedAt: new Date() };
        if (legacyStatuses.includes(booking.status)) updates.status = 'accepted';
        if (Array.isArray(booking.statusHistory)) {
            updates.statusHistory = booking.statusHistory.map((entry) => ({
                ...entry,
                status: mapStatus(entry.status),
            }));
        }
        await bookings.updateOne({ _id: booking._id }, { $set: updates });
    }
    console.log(`[db] Migrated ${legacy.length} legacy booking(s) to the current status pipeline`);
}

// ---------- BetterAuth ----------
const auth = betterAuth({
    secret: process.env.BETTER_AUTH_SECRET || 'dev-only-better-auth-secret',
    baseURL: process.env.BETTER_AUTH_URL || 'http://localhost:5000',
    trustedOrigins: [process.env.CLIENT_URL || 'http://localhost:3000'],
    database: mongodbAdapter(database, { client: connectedClient, usePlural: true, transaction: false }),
    emailAndPassword: { enabled: true, minPasswordLength: 6 },
    user: {
        additionalFields: {
            role: { type: 'string', defaultValue: 'customer', required: false },
            phone: { type: 'string', required: false },
            area: { type: 'string', required: false },
            bio: { type: 'string', required: false },
            plan: { type: 'string', defaultValue: 'free', required: false, input: false },
        },
    },
    databaseHooks: {
        user: {
            create: {
                before: async (user) => ({
                    data: { ...user, role: ['customer', 'technician', 'admin'].includes(user.role) ? user.role : 'customer', plan: 'free' },
                }),
            },
            update: {
                before: async (user) => {
                    const { role, plan, ...safeFields } = user;
                    return { data: safeFields };
                },
            },
        },
    },
});

// ---------- auth bridge ----------
// Registered before the BetterAuth catch-all so these routes are reachable.
app.get('/api/auth/token', async (req, res) => {
    const session = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session?.user) return res.status(401).send({ message: 'No active session' });
    const id = toObjectId(session.user.id);
    const dbUser = id ? await users.findOne({ _id: id }) : null;
    if (!dbUser || dbUser.status === 'suspended') return res.status(401).send({ message: 'No active session' });
    res.send({ token: signAccessToken(dbUser ?? session.user) });
});

app.get('/api/auth/me', async (req, res) => {
    const session = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session?.user) return res.status(401).send({ message: 'No active session' });
    const id = toObjectId(session.user.id);
    const dbUser = id ? await users.findOne({ _id: id }) : null;
    if (dbUser) { delete dbUser.password; delete dbUser.passwordHash; }
    res.send({ user: dbUser ?? session.user });
});

const betterAuthHandler = toNodeHandler(auth);
// Express 5 compatible — `*` alone throws PathError
app.all('/api/auth', betterAuthHandler);
app.all('/api/auth/{*splat}', betterAuthHandler);

// ---------- Stripe webhook (raw body — must be before express.json) ----------
app.post('/api/payments/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
    const secret = process.env.STRIPE_WEBHOOK_SECRET;
    if (!stripe || !secret) return res.status(503).send({ message: 'Stripe webhook is not configured' });

    const signature = req.headers['stripe-signature'];
    if (!signature) return res.status(400).send({ message: 'Missing stripe-signature header' });

    let event;
    try {
        event = stripe.webhooks.constructEvent(req.body, signature, secret);
    } catch (error) {
        return res.status(400).send({ message: `Invalid webhook signature: ${error.message}` });
    }

    if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
        const session = event.data.object;
        if (session.payment_status === 'paid') {
            const payment = await recordPaidCheckout(session);
            if (!payment) console.warn('[payments] Paid checkout was not recorded:', session.id);
        }
    }
    res.send({ received: true });
});

app.use(express.json());

// The web client expects Mongo documents with `id` (not `_id`) and ISO dates.
// Applies to every API response while leaving the BetterAuth routes untouched.
function serialize(value) {
    if (value === null || value === undefined) return value;
    if (value instanceof Date) return value.toISOString();
    if (typeof value !== 'object') return value;
    if (value._bsontype) return typeof value.toString === 'function' ? value.toString() : String(value);
    if (Array.isArray(value)) return value.map(serialize);

    const result = {};
    for (const [key, item] of Object.entries(value)) {
        if (key === '_id') {
            result.id = item && typeof item.toString === 'function' ? item.toString() : String(item);
        } else {
            result[key] = serialize(item);
        }
    }
    return result;
}

app.use((req, res, next) => {
    const json = res.json.bind(res);
    res.json = (body) => json(serialize(body));
    next();
});

// ---------- helpers ----------
if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET must be configured');
const JWT_SECRET = process.env.JWT_SECRET;
const PERMISSIONS = {
    customer: ['requestRepair', 'pay', 'editOwnProfile'],
    technician: ['manageService', 'manageRequests', 'editOwnProfile'],
    admin: ['moderate', 'viewAllPayments', 'editOwnProfile'],
};
const PLAN_JOB_LIMIT = { free: 3, pro: Infinity };
const can = (role, capability) => (PERMISSIONS[role] ?? []).includes(capability);

function signAccessToken(user) {
    return jwt.sign({
        id: user?._id?.toString?.() ?? '',
        email: user?.email ?? '',
        role: user?.role ?? 'customer',
        name: user?.name ?? '',
    }, JWT_SECRET, { expiresIn: '7d' });
}

// ---------- auth middleware ----------
const verifyToken = async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).send({ message: 'Unauthorized' });

    const token = authHeader.split(' ')[1];
    if (!token) return res.status(401).send({ message: 'Unauthorized' });

    let decoded;
    try {
        decoded = jwt.verify(token, JWT_SECRET);
    } catch {
        return res.status(401).send({ message: 'Unauthorized' });
    }

    let user;
    if (decoded.email) user = await users.findOne({ email: String(decoded.email).toLowerCase() });
    else if (decoded.id) {
        const id = toObjectId(decoded.id);
        if (!id) return res.status(401).send({ message: 'Unauthorized' });
        user = await users.findOne({ _id: id });
    }

    if (!user) return res.status(401).send({ message: 'Unauthorized' });
    if (user.status === 'suspended') return res.status(403).send({ message: 'Account suspended' });

    req.user = user;
    next();
};

const verifyCustomer = (req, res, next) => {
    if (req.user.role !== 'customer' || !can(req.user.role, 'requestRepair')) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    next();
};

const verifyTechnician = (req, res, next) => {
    if (req.user.role !== 'technician' || !can(req.user.role, 'manageService')) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    next();
};

const verifyAdmin = (req, res, next) => {
    if (req.user.role !== 'admin' || !can(req.user.role, 'moderate')) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    next();
};

// ---------- base routes ----------
app.get('/', (req, res) => res.send('FixNest API is running'));

app.get('/api/health', (req, res) => {
    res.send({ status: 'ok', service: 'FixNest-api', time: new Date().toISOString() });
});

// ---------- services ----------
const CATEGORIES = ['Smartphone', 'Laptop & PC', 'AC', 'Refrigerator', 'TV', 'Washing Machine', 'Electrical'];
const MODES = ['Home Visit', 'Shop Drop-off'];

app.get('/api/services', async (req, res) => {
    if (req.query.featured === '1' || req.query.featured === 'true') {
        const result = await services.find({ approvalStatus: 'approved', isAvailable: true }).sort({ createdAt: -1 }).limit(6).toArray();
        return res.send(result);
    }

    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 12));
    const query = { approvalStatus: 'approved', isAvailable: true };

    if (typeof req.query.search === 'string' && req.query.search.trim()) {
        const term = req.query.search.trim().slice(0, 100).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        query.$or = [
            { title: { $regex: term, $options: 'i' } },
            { category: { $regex: term, $options: 'i' } },
        ];
    }
    if (typeof req.query.category === 'string' && req.query.category.trim()) query.category = req.query.category.trim();
    if (typeof req.query.mode === 'string' && req.query.mode.trim()) query.serviceMode = req.query.mode.trim();

    let sort = { createdAt: -1 };
    if (req.query.sort === 'price-asc') sort = { basePrice: 1, createdAt: -1 };
    if (req.query.sort === 'price-desc') sort = { basePrice: -1, createdAt: -1 };

    const total = await services.countDocuments(query);
    const items = await services.find(query).sort(sort).skip((page - 1) * limit).limit(limit).toArray();
    res.send({ items, total, page, limit, totalPages: Math.ceil(total / limit) });
});

app.get('/api/services/mine', verifyToken, verifyTechnician, async (req, res) => {
    const result = await services.find({ technicianEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
    res.send(result);
});

app.post('/api/services', verifyToken, verifyTechnician, async (req, res) => {
    const body = req.body;
    const required = ['title', 'category', 'description', 'image', 'basePrice', 'estimatedDuration', 'serviceMode', 'serviceArea'];
    for (const field of required) {
        if (body[field] === undefined || body[field] === null || String(body[field]).trim() === '') {
            return res.status(400).send({ message: `${field} is required` });
        }
    }
    if (!CATEGORIES.includes(body.category)) return res.status(400).send({ message: 'Invalid category' });
    if (!MODES.includes(body.serviceMode)) return res.status(400).send({ message: 'Invalid serviceMode' });
    if (String(body.title).trim().length < 3) return res.status(400).send({ message: 'title must be at least 3 characters' });
    if (String(body.description).trim().length < 10) return res.status(400).send({ message: 'description must be at least 10 characters' });
    if (!isValidHttpUrl(String(body.image).trim())) return res.status(400).send({ message: 'image must be a valid URL' });
    const price = Number(body.basePrice);
    if (!Number.isFinite(price) || price <= 0) return res.status(400).send({ message: 'basePrice must be greater than 0' });

    const activeCount = await services.countDocuments({ technicianEmail: req.user.email });
    const plan = req.user.plan === 'pro' ? 'pro' : 'free';
    if (activeCount >= (PLAN_JOB_LIMIT[plan] ?? PLAN_JOB_LIMIT.free)) {
        return res.status(400).send({ message: `Plan limit reached (${plan}) — switch to Pro for unlimited listings` });
    }

    const now = new Date();
    const doc = {
        title: String(body.title).trim(),
        category: body.category,
        description: String(body.description).trim(),
        image: String(body.image).trim(),
        basePrice: price,
        estimatedDuration: String(body.estimatedDuration).trim(),
        serviceMode: body.serviceMode,
        serviceArea: String(body.serviceArea).trim(),
        technicianName: req.user.name || 'Technician',
        technicianEmail: req.user.email,
        technicianImage: body.technicianImage || req.user.image || '',
        technicianBio: body.technicianBio || req.user.bio || '',
        approvalStatus: 'pending',
        isAvailable: true,
        createdAt: now,
        updatedAt: now,
    };
    const result = await services.insertOne(doc);
    res.status(201).send(await services.findOne({ _id: result.insertedId }));
});

app.patch('/api/services/:id/availability', verifyToken, verifyTechnician, async (req, res) => {
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid service id' });
    const query = { _id: id };
    const service = await services.findOne(query);
    if (!service) return res.status(404).send({ message: 'Service not found' });
    if (String(service.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }

    const requested = typeof req.body?.isAvailable === 'boolean' ? req.body.isAvailable : !service.isAvailable;
    const updated = await services.findOneAndUpdate(
        query,
        { $set: { isAvailable: requested, updatedAt: new Date() } },
        { returnDocument: 'after' },
    );
    res.send(updated);
});

app.get('/api/services/:id', async (req, res) => {
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid service id' });
    const result = await services.findOne({
        _id: id,
        approvalStatus: 'approved',
        isAvailable: true,
    });
    if (!result) return res.status(404).send({ message: 'Service not found' });
    res.send(result);
});

app.patch('/api/services/:id', verifyToken, verifyTechnician, async (req, res) => {
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid service id' });
    const query = { _id: id };
    const service = await services.findOne(query);
    if (!service) return res.status(404).send({ message: 'Service not found' });
    if (String(service.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }

    const editable = ['title', 'category', 'description', 'image', 'estimatedDuration', 'serviceMode', 'serviceArea', 'technicianImage', 'technicianBio'];
    const updates = {};
    for (const field of editable) {
        if (req.body[field] !== undefined && req.body[field] !== null) updates[field] = String(req.body[field]).trim();
    }
    if (req.body.basePrice !== undefined) updates.basePrice = Number(req.body.basePrice);
    if (!Object.keys(updates).length) return res.status(400).send({ message: 'No editable fields were provided' });

    if (updates.title !== undefined && updates.title.length < 3) return res.status(400).send({ message: 'title must be at least 3 characters' });
    if (updates.description !== undefined && updates.description.length < 10) return res.status(400).send({ message: 'description must be at least 10 characters' });
    if (updates.category !== undefined && !CATEGORIES.includes(updates.category)) return res.status(400).send({ message: 'Invalid category' });
    if (updates.serviceMode !== undefined && !MODES.includes(updates.serviceMode)) return res.status(400).send({ message: 'Invalid serviceMode' });
    if (updates.basePrice !== undefined && (!Number.isFinite(updates.basePrice) || updates.basePrice <= 0)) {
        return res.status(400).send({ message: 'basePrice must be greater than 0' });
    }
    if (updates.image !== undefined && !isValidHttpUrl(updates.image)) return res.status(400).send({ message: 'image must be a valid URL' });

    const updated = await services.findOneAndUpdate(
        query,
        { $set: { ...updates, approvalStatus: 'pending', updatedAt: new Date() } },
        { returnDocument: 'after' },
    );
    res.send(updated);
});

app.delete('/api/services/:id', verifyToken, verifyTechnician, async (req, res) => {
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid service id' });
    const query = { _id: id };
    const service = await services.findOne(query);
    if (!service) return res.status(404).send({ message: 'Service not found' });
    if (String(service.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    await services.deleteOne(query);
    res.send({ message: 'Service deleted' });
});

// ---------- bookings ----------
// Workflow: requested -> accepted/rejected (technician) or cancelled (customer)
// -> in-progress -> completed (technician sets finalAmount) -> paid (Stripe).
// Only active states block a new request for the same service; completed,
// rejected and cancelled bookings free the customer to book again.
const ACTIVE_STATUSES = ['requested', 'accepted', 'in-progress'];
const CUSTOMER_CANCELLABLE = ['requested'];
const TECHNICIAN_TRANSITIONS = {
    requested: ['accepted', 'rejected'],
    accepted: ['in-progress'],
    'in-progress': ['completed'],
};

function appendHistory(booking, status, changedAt = new Date()) {
    return [...(booking.statusHistory ?? []), { status, changedAt }];
}

app.post('/api/bookings', verifyToken, verifyCustomer, async (req, res) => {
    const body = req.body;
    const serviceId = body.serviceId ?? body.service;
    if (!serviceId) return res.status(400).send({ message: 'serviceId is required' });
    if (!body.phone && !body.customerPhone) return res.status(400).send({ message: 'phone is required' });
    if (!body.address) return res.status(400).send({ message: 'address is required' });
    if (!body.preferredDate || Number.isNaN(new Date(body.preferredDate).getTime())) {
        return res.status(400).send({ message: 'A valid preferredDate is required' });
    }
    if (String(body.problemDescription ?? '').trim().length < 20) {
        return res.status(400).send({ message: 'problemDescription must be at least 20 characters' });
    }

    const objectId = toObjectId(serviceId);
    if (!objectId) return res.status(400).send({ message: 'Invalid serviceId' });
    if (String(body.address).trim().length > 300) return res.status(400).send({ message: 'address is too long' });
    if (String(body.problemDescription).trim().length > 2000) return res.status(400).send({ message: 'problemDescription is too long' });

    const service = await services.findOne({ _id: objectId, approvalStatus: 'approved', isAvailable: true });
    if (!service) return res.status(404).send({ message: 'Service not found or unavailable' });

    const duplicate = await bookings.findOne({ customerEmail: req.user.email, serviceId: objectId, status: { $in: ACTIVE_STATUSES } });
    if (duplicate) return res.status(400).send({ message: 'You already have an active request for this service' });

    const now = new Date();
    const doc = {
        serviceId: objectId,
        serviceTitle: service.title,
        serviceImage: service.image,
        category: service.category,
        basePrice: Number(service.basePrice),
        technicianName: service.technicianName,
        technicianEmail: service.technicianEmail,
        customerName: req.user.name || '',
        customerEmail: req.user.email,
        customerPhone: String(body.phone ?? body.customerPhone).trim(),
        address: String(body.address).trim(),
        preferredDate: new Date(body.preferredDate).toISOString(),
        problemDescription: String(body.problemDescription).trim(),
        status: 'requested',
        finalAmount: Number(service.basePrice),
        paymentStatus: 'unpaid',
        activeKey: 'active',
        statusHistory: [{ status: 'requested', changedAt: now }],
        createdAt: now,
        updatedAt: now,
    };
    try {
        const result = await bookings.insertOne(doc);
        res.status(201).send({ ...doc, _id: result.insertedId });
    } catch (error) {
        if (error?.code === 11000) {
            return res.status(400).send({ message: 'You already have an active request for this service' });
        }
        throw error;
    }
});

app.get('/api/bookings/my', verifyToken, verifyCustomer, async (req, res) => {
    const result = await bookings.find({ customerEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
    res.send(result);
});

app.get('/api/bookings/technician', verifyToken, verifyTechnician, async (req, res) => {
    const result = await bookings.find({ technicianEmail: req.user.email }).sort({ createdAt: -1 }).toArray();
    res.send(result);
});

app.patch('/api/bookings/:id/cancel', verifyToken, verifyCustomer, async (req, res) => {
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid booking id' });
    const query = { _id: id };
    const booking = await bookings.findOne(query);
    if (!booking) return res.status(404).send({ message: 'Booking not found' });
    if (String(booking.customerEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    if (!CUSTOMER_CANCELLABLE.includes(booking.status)) {
        return res.status(400).send({ message: `A booking in "${booking.status}" status can no longer be cancelled` });
    }

    const now = new Date();
    const statusHistory = appendHistory(booking, 'cancelled', now);
    await bookings.updateOne(query, {
        $set: { status: 'cancelled', statusHistory, cancelledAt: now, updatedAt: now },
        $unset: { activeKey: '' },
    });
    res.send(await bookings.findOne(query));
});

app.patch('/api/bookings/:id/status', verifyToken, verifyTechnician, async (req, res) => {
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid booking id' });
    const query = { _id: id };
    const booking = await bookings.findOne(query);
    if (!booking) return res.status(404).send({ message: 'Booking not found' });
    if (String(booking.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }

    const nextStatus = req.body.status;
    if (!TECHNICIAN_TRANSITIONS[booking.status]?.includes(nextStatus)) {
        return res.status(400).send({ message: `Cannot change status from "${booking.status}" to "${nextStatus}"` });
    }

    const updates = {};
    if (nextStatus === 'completed') {
        // The technician must supply the final amount when completing the job.
        const finalAmount = Number(req.body.finalAmount);
        if (!Number.isFinite(finalAmount) || finalAmount <= 0) {
            return res.status(400).send({ message: 'finalAmount must be a number greater than 0' });
        }
        updates.finalAmount = finalAmount;
    }

    const now = new Date();
    const statusHistory = appendHistory(booking, nextStatus, now);
    Object.assign(updates, { status: nextStatus, statusHistory, updatedAt: now });

    await bookings.updateOne(
        query,
        nextStatus === 'completed' || nextStatus === 'rejected'
            ? { $set: updates, $unset: { activeKey: '' } }
            : { $set: updates },
    );
    res.send(await bookings.findOne(query));
});

// ---------- users ----------
const PROFILE_FIELDS = ['name', 'phone', 'area', 'bio', 'image'];

app.patch('/api/users/profile', verifyToken, async (req, res) => {
    const updates = {};
    for (const field of PROFILE_FIELDS) {
        if (req.body[field] !== undefined && req.body[field] !== null) updates[field] = String(req.body[field]).trim();
    }
    if (!Object.keys(updates).length) return res.status(400).send({ message: 'No profile fields were provided' });
    if (updates.name !== undefined && !updates.name) return res.status(400).send({ message: 'name cannot be empty' });
    if (updates.name !== undefined && updates.name.length > 100) return res.status(400).send({ message: 'name is too long' });
    if (updates.phone !== undefined && updates.phone.length > 50) return res.status(400).send({ message: 'phone is too long' });
    if (updates.area !== undefined && updates.area.length > 120) return res.status(400).send({ message: 'area is too long' });
    if (updates.bio !== undefined && updates.bio.length > 1000) return res.status(400).send({ message: 'bio is too long' });
    if (updates.image !== undefined && updates.image && !isValidHttpUrl(updates.image)) {
        return res.status(400).send({ message: 'image must be a valid URL' });
    }

    await users.updateOne({ _id: req.user._id }, { $set: { ...updates, updatedAt: new Date() } });
    const updated = await users.findOne({ _id: req.user._id });
    if (updated) { delete updated.password; delete updated.passwordHash; }
    res.send(updated);
});

// ---------- admin ----------
app.get('/api/admin/users', verifyToken, verifyAdmin, async (req, res) => {
    const result = await users.find({}).sort({ createdAt: -1 }).toArray();
    result.forEach((u) => { delete u.password; delete u.passwordHash; });
    res.send(result);
});

app.patch('/api/admin/users/:id/role', verifyToken, verifyAdmin, async (req, res) => {
    const role = req.body.role;
    if (!['customer', 'technician', 'admin'].includes(role)) return res.status(400).send({ message: 'Invalid role' });
    if (req.params.id === req.user._id.toString()) return res.status(400).send({ message: 'You cannot change your own role' });
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid user id' });

    const result = await users.updateOne({ _id: id }, { $set: { role, updatedAt: new Date() } });
    if (!result.matchedCount) return res.status(404).send({ message: 'User not found' });
    const updated = await users.findOne({ _id: id });
    if (updated) { delete updated.password; delete updated.passwordHash; }
    res.send(updated);
});

app.get('/api/admin/services', verifyToken, verifyAdmin, async (req, res) => {
    const result = await services.find({}).toArray();
    res.send(result);
});

app.patch('/api/admin/services/:id/approval', verifyToken, verifyAdmin, async (req, res) => {
    const approvalStatus = req.body.approvalStatus;
    if (!['approved', 'rejected'].includes(approvalStatus)) {
        return res.status(400).send({ message: 'approvalStatus must be approved or rejected' });
    }
    const id = toObjectId(req.params.id);
    if (!id) return res.status(400).send({ message: 'Invalid service id' });

    const result = await services.updateOne({ _id: id }, { $set: { approvalStatus, updatedAt: new Date() } });
    if (!result.matchedCount) return res.status(404).send({ message: 'Service not found' });
    res.send(await services.findOne({ _id: id }));
});

app.get('/api/admin/bookings', verifyToken, verifyAdmin, async (req, res) => {
    const result = await bookings.find({}).sort({ createdAt: -1 }).toArray();
    res.send(result);
});

app.get('/api/admin/payments/summary', verifyToken, verifyAdmin, async (req, res) => {
    const items = await payments.find({}).toArray();
    const totalRevenue = items.reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
    res.send({ items, totalRevenue });
});

app.get('/api/admin/payments', verifyToken, verifyAdmin, async (req, res) => {
    const items = await payments.find({}).sort({ paidAt: -1, createdAt: -1 }).toArray();
    const totalRevenue = items.reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
    res.setHeader('X-Total-Revenue', String(totalRevenue));
    if (req.query.summary === '1') return res.send({ items, totalRevenue });
    res.send(items);
});

// ---------- uploads ----------
const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024, files: 1 },
    fileFilter: (req, file, callback) => {
        const allowed = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
        if (allowed.includes(file.mimetype)) callback(null, true);
        else callback(new Error('Only JPG, PNG, WEBP or GIF images are allowed'));
    },
});

app.post('/api/uploads/image', verifyToken, upload.single('image'), async (req, res) => {
    const apiKey = process.env.IMGBB_API_KEY;
    if (!apiKey) return res.status(503).send({ message: 'Image uploads unavailable: IMGBB_API_KEY not configured' });
    if (!req.file) return res.status(400).send({ message: 'No image file provided (field name: "image")' });

    const form = new FormData();
    form.append('key', apiKey);
    form.append('image', req.file.buffer.toString('base64'));

    let response;
    try {
        response = await fetch('https://api.imgbb.com/1/upload', { method: 'POST', body: form });
    } catch {
        return res.status(502).send({ message: 'Failed to reach image upload service' });
    }

    const data = await response.json().catch(() => ({}));
    const hostedUrl = data?.data?.url;
    if (!response.ok || !data?.success || !isValidHttpUrl(hostedUrl)) {
        return res.status(502).send({ message: data?.error?.message || 'Image upload failed' });
    }
    res.send({ url: hostedUrl });
});

// ---------- payments ----------
const PAYMENT_CURRENCY = 'usd';

async function reconcilePaidBooking(payment) {
    const bookingId = toObjectId(payment.bookingId) || payment.bookingId;
    if (!bookingId) return payment;
    await bookings.updateOne(
        { _id: bookingId, status: 'completed' },
        { $set: { paymentStatus: 'paid', paidAt: payment.paidAt, updatedAt: new Date() } },
    );
    return payment;
}

async function recordPaidCheckout(session) {
    const stripeSessionId = session.id;
    const bookingId = session.metadata?.bookingId;
    if (!stripeSessionId || !bookingId) return null;
    const objectId = toObjectId(bookingId);
    if (!objectId) return null;

    const existing = await payments.findOne({ stripeSessionId });
    if (existing) return reconcilePaidBooking(existing);

    const booking = await bookings.findOne({ _id: objectId });
    if (!booking || booking.status !== 'completed') return null;

    const existingBookingPayment = await payments.findOne({ bookingId: objectId });
    if (existingBookingPayment) return reconcilePaidBooking(existingBookingPayment);

    // The amount and currency are authoritative from MongoDB, never from the client.
    const amount = Number(booking.finalAmount);
    const paidAmount = session.amount_total === undefined || session.amount_total === null
        ? amount
        : Number(session.amount_total) / 100;
    const currency = String(session.currency || PAYMENT_CURRENCY).toLowerCase();
    if (!Number.isFinite(amount) || amount <= 0 || currency !== PAYMENT_CURRENCY ||
        Math.abs(paidAmount - amount) > 0.009) {
        console.warn('[payments] Ignored Stripe session with mismatched amount/currency', stripeSessionId);
        return null;
    }

    const paidAt = new Date();
    const doc = {
        bookingId: objectId,
        serviceTitle: booking.serviceTitle,
        customerName: booking.customerName,
        customerEmail: booking.customerEmail,
        technicianName: booking.technicianName,
        technicianEmail: booking.technicianEmail,
        amount,
        currency: currency.toUpperCase(),
        transactionId: session.payment_intent || stripeSessionId,
        stripeSessionId,
        paymentStatus: 'paid',
        paidAt,
        createdAt: paidAt,
    };

    try {
        const result = await payments.insertOne(doc);
        return await reconcilePaidBooking({ ...doc, _id: result.insertedId });
    } catch (error) {
        if (error?.code === 11000) {
            const raced = await payments.findOne({
                $or: [{ stripeSessionId }, { bookingId: objectId }],
            });
            if (raced) return reconcilePaidBooking(raced);
        }
        throw error;
    }
}

function clientUrl() {
    return String(process.env.CLIENT_URL || 'http://localhost:3000')
        .split(',')[0]
        .trim()
        .replace(/\/$/, '');
}

app.post('/api/payments/create-checkout-session', verifyToken, verifyCustomer, async (req, res) => {
    if (!stripe) return res.status(503).send({ message: 'Payments unavailable: STRIPE_SECRET_KEY not configured' });
    if (!req.body.bookingId) return res.status(400).send({ message: 'bookingId is required' });

    const objectId = toObjectId(req.body.bookingId);
    if (!objectId) return res.status(400).send({ message: 'Invalid bookingId' });
    const booking = await bookings.findOne({ _id: objectId });
    if (!booking || String(booking.customerEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(404).send({ message: 'Booking not found' });
    }
    if (booking.status !== 'completed') return res.status(400).send({ message: 'Booking must be completed before payment' });
    if (booking.paymentStatus === 'paid' || await payments.findOne({ bookingId: objectId })) {
        return res.status(400).send({ message: 'Booking is already paid' });
    }

    const unitAmount = Math.round(Number(booking.finalAmount) * 100);
    if (!Number.isFinite(unitAmount) || unitAmount <= 0) return res.status(400).send({ message: 'Invalid final amount' });

    try {
        const session = await stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: [{
                quantity: 1,
                price_data: {
                    currency: PAYMENT_CURRENCY,
                    unit_amount: unitAmount,
                    product_data: { name: booking.serviceTitle || 'FixNest repair service' },
                },
            }],
            metadata: { bookingId: objectId.toString(), customerEmail: booking.customerEmail },
            success_url: `${clientUrl()}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
            cancel_url: `${clientUrl()}/payment/cancel`,
        });
        if (!session.url) return res.status(502).send({ message: 'Stripe did not return a checkout URL' });
        res.send({ url: session.url });
    } catch (error) {
        console.error('[payments] checkout error', error?.message || error);
        return res.status(502).send({ message: 'Could not start checkout. Please try again.' });
    }
});

app.get('/api/payments/verify', verifyToken, verifyCustomer, async (req, res) => {
    if (!stripe) return res.status(503).send({ message: 'Payments unavailable: STRIPE_SECRET_KEY not configured' });

    const sessionId = req.query.session_id;
    if (!sessionId || typeof sessionId !== 'string') return res.status(400).send({ message: 'session_id is required' });

    let session;
    try {
        session = await stripe.checkout.sessions.retrieve(sessionId);
    } catch (error) {
        console.error('[payments] verify error', error?.message || error);
        return res.status(400).send({ message: 'Invalid payment session' });
    }

    const bookingId = session.metadata?.bookingId;
    if (!bookingId) return res.status(400).send({ message: 'Checkout session is missing its booking reference' });
    const objectId = toObjectId(bookingId);
    if (!objectId) return res.status(400).send({ message: 'Invalid booking reference' });

    const booking = await bookings.findOne({ _id: objectId });
    if (!booking) return res.status(404).send({ message: 'Booking for this checkout session was not found' });
    if (String(booking.customerEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'This checkout session does not belong to you' });
    }
    if (session.mode !== 'payment' || session.payment_status !== 'paid') {
        return res.status(400).send({ message: 'Payment has not been completed' });
    }

    const payment = await recordPaidCheckout(session);
    if (!payment) return res.status(409).send({ message: 'Payment details do not match this booking' });

    res.send({ amount: Number(payment.amount), transactionId: payment.transactionId, bookingId: String(payment.bookingId) });
});

app.get('/api/payments/my', verifyToken, verifyCustomer, async (req, res) => {
    const result = await payments.find({ customerEmail: req.user.email }).sort({ paidAt: -1 }).toArray();
    res.send(result);
});

// ---------- 404 ----------
app.use((req, res) => {
    res.status(404).send({ message: `Route not found: ${req.method} ${req.path}` });
});

// ---------- error handler ----------
app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    console.error(err);
    if (err?.name === 'MulterError' || err?.message === 'Only image files are allowed') {
        return res.status(400).send({ message: err.message });
    }
    if (err?.type === 'entity.parse.failed') return res.status(400).send({ message: 'Invalid JSON body' });
    if (err?.name === 'BSONError' || err?.name === 'BSONTypeError') {
        return res.status(400).send({ message: 'Invalid identifier' });
    }
    res.status(500).send({ message: process.env.NODE_ENV === 'production' ? 'Internal server error' : (err.message ?? 'Internal server error') });
});

// ---------- seed data ----------
const accounts = [
    { name: 'Ava Technician', email: 'tech1@FixNest.com', password: 'Tech123', role: 'technician', phone: '+1 555 0101', area: 'Downtown', bio: 'Certified smartphone and laptop repair specialist.' },
    { name: 'Noah Technician', email: 'tech2@FixNest.com', password: 'Tech123', role: 'technician', phone: '+1 555 0102', area: 'Westside', bio: 'Appliance and electrical repair expert.' },
    { name: 'FixNest Admin', email: process.env.ADMIN_EMAIL || 'admin@FixNest.com', password: process.env.ADMIN_PASSWORD || 'Admin123', role: 'admin', phone: '+1 555 0100', area: 'Central', bio: 'FixNest operations administrator.' },
    { name: 'Mia Customer', email: 'customer1@FixNest.com', password: 'Customer123', role: 'customer', phone: '+1 555 0201', area: 'Downtown', bio: '' },
    { name: 'Liam Customer', email: 'customer2@FixNest.com', password: 'Customer123', role: 'customer', phone: '+1 555 0202', area: 'Westside', bio: '' },
    { name: 'FixNest Admin', email: 'admin@gmail.com', password: '123456', role: 'admin', phone: '+1 555 0001', area: 'Central', bio: 'Demo admin account.' },
    { name: 'Rahim Technician', email: 'rahim@FixNest.com', password: '123456', role: 'technician', phone: '+1 555 0002', area: 'Downtown', bio: 'Demo technician account.' },
    { name: 'Mia Customer', email: 'customer@gmail.com', password: '123456', role: 'customer', phone: '+1 555 0003', area: 'Downtown', bio: '' },
];

const serviceSeeds = [
    { title: 'iPhone Screen Replacement', category: 'Smartphone', description: 'Cracked or unresponsive display replaced with genuine-grade panel.', price: 89, duration: '45-60 min', mode: 'Shop Drop-off', area: 'Downtown', tech: 'rahim@FixNest.com', image: 'https://images.unsplash.com/photo-1512941937669-90a1b58e7e9c?auto=format&fit=crop&w=900&q=80' },
    { title: 'Android Battery Replacement', category: 'Smartphone', description: 'Fast battery diagnostics and replacement with 6-month warranty.', price: 59, duration: '30-45 min', mode: 'Home Visit', area: 'Westside', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1598327105666-5b89351aff97?auto=format&fit=crop&w=900&q=80' },
    { title: 'Laptop Screen & Display Repair', category: 'Laptop & PC', description: 'Flickering, cracked or black laptop displays repaired same-day.', price: 129, duration: '1-2 hours', mode: 'Shop Drop-off', area: 'Downtown', tech: 'rahim@FixNest.com', image: 'https://images.unsplash.com/photo-1517336714731-489689fd1ca8?auto=format&fit=crop&w=900&q=80' },
    { title: 'Desktop PC Tune-Up & Virus Removal', category: 'Laptop & PC', description: 'System clean-up, malware removal and performance optimisation.', price: 75, duration: '1-2 hours', mode: 'Home Visit', area: 'Westside', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1587831990711-23ca6441447b?auto=format&fit=crop&w=900&q=80' },
    { title: 'Split AC Deep Cleaning & Servicing', category: 'AC', description: 'Indoor unit deep clean, coil treatment and airflow restoration.', price: 99, duration: '1-2 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1626654033368-73b0864b2e7d?auto=format&fit=crop&w=900&q=80' },
    { title: 'AC Gas Refill & Leak Repair', category: 'AC', description: 'Refrigerant leak detection and cooling performance test.', price: 145, duration: '2-3 hours', mode: 'Home Visit', area: 'Westside', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1615874959474-d609969a20ed?auto=format&fit=crop&w=900&q=80' },
    { title: 'Refrigerator Compressor Repair', category: 'Refrigerator', description: 'Cooling failure, compressor and thermostat repair.', price: 189, duration: '2-3 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1571175443880-49e1d25b2bc5?auto=format&fit=crop&w=900&q=80' },
    { title: 'Fridge Door Seal Replacement', category: 'Refrigerator', description: 'Worn gasket replacement to stop cold air leaks.', price: 79, duration: '45-60 min', mode: 'Home Visit', area: 'Westside', tech: 'rahim@FixNest.com', image: 'https://images.unsplash.com/photo-1556911220-bff31c812dba?auto=format&fit=crop&w=900&q=80' },
    { title: 'Smart TV Screen Repair', category: 'TV', description: 'LED/LCD panel repair for cracked screens and dead pixels.', price: 219, duration: '2-3 hours', mode: 'Home Visit', area: 'Downtown', tech: 'rahim@FixNest.com', image: 'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?auto=format&fit=crop&w=900&q=80' },
    { title: 'TV Power Board & Backlight Fix', category: 'TV', description: 'No-power and dim-screen issues repaired with genuine boards.', price: 115, duration: '1-2 hours', mode: 'Shop Drop-off', area: 'Westside', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1461151304267-38535e780c79?auto=format&fit=crop&w=900&q=80' },
    { title: 'Washing Machine Drum & Motor Repair', category: 'Washing Machine', description: 'Drum not spinning and drainage faults fixed.', price: 139, duration: '1-2 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1626806787461-102c1bfaaea1?auto=format&fit=crop&w=900&q=80' },
    { title: 'Washer Pump & Hose Replacement', category: 'Washing Machine', description: 'Leaking or clogged pumps and hoses replaced.', price: 85, duration: '60-90 min', mode: 'Home Visit', area: 'Westside', tech: 'rahim@FixNest.com', image: 'https://images.unsplash.com/photo-1604335399105-a0c585fd81a1?auto=format&fit=crop&w=900&q=80' },
    { title: 'Home Electrical Wiring Inspection', category: 'Electrical', description: 'Certified safety inspection and faulty socket replacement.', price: 95, duration: '1-2 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@FixNest.com', image: 'https://images.unsplash.com/photo-1621905251189-08b45d6a269e?auto=format&fit=crop&w=900&q=80' },
    { title: 'Circuit Breaker & Fuse Box Repair', category: 'Electrical', description: 'Tripping breakers and fuse box faults repaired.', price: 120, duration: '1-2 hours', mode: 'Home Visit', area: 'Westside', tech: 'rahim@FixNest.com', image: 'https://images.unsplash.com/photo-1504307651254-35680f356dfd?auto=format&fit=crop&w=900&q=80' },
];

const WORKFLOW_CHAIN = ['requested', 'accepted', 'in-progress', 'completed'];

function buildHistory(status) {
    const normalized = status;
    let sequence;

    if (normalized === 'rejected') sequence = ['requested', 'rejected'];
    else if (normalized === 'cancelled') sequence = ['requested', 'cancelled'];
    else {
        const index = WORKFLOW_CHAIN.indexOf(normalized);
        sequence = WORKFLOW_CHAIN.slice(0, index === -1 ? 1 : index + 1);
    }

    return sequence.map((step, index) => ({
        status: step,
        changedAt: new Date(Date.now() + index * 60 * 60 * 1000),
    }));
}

async function seedDatabase() {
    console.log('[seed] Connected to MongoDB');

    const createdAccounts = [];
    for (const account of accounts) {
        const email = account.email.toLowerCase();
        let user = await users.findOne({ email });
        if (!user) {
            const signupRole = account.role === 'admin' ? 'customer' : account.role;
            await auth.api.signUpEmail({
                body: {
                    name: account.name,
                    email,
                    password: account.password,
                    role: signupRole,
                    phone: account.phone,
                    area: account.area,
                    bio: account.bio,
                },
            });
        }
        await users.updateOne({ email }, {
            $set: {
                role: account.role,
                phone: account.phone,
                area: account.area,
                bio: account.bio,
                plan: account.role === 'technician' ? 'pro' : 'free',
            },
        });
        user = await users.findOne({ email });
        createdAccounts.push({ ...account, id: user._id.toString() });
    }

    const userByEmail = Object.fromEntries(createdAccounts.map((a) => [a.email.toLowerCase(), a]));

    let servicesCreated = 0;
    const createdServices = [];
    for (const seed of serviceSeeds) {
        let service = await services.findOne({ title: seed.title });
        if (!service) {
            const technician = userByEmail[seed.tech];
            const now = new Date(Date.now() - servicesCreated * 60 * 60 * 1000);
            const result = await services.insertOne({
                title: seed.title,
                category: seed.category,
                description: seed.description,
                image: seed.image,
                basePrice: seed.price,
                estimatedDuration: seed.duration,
                serviceMode: seed.mode,
                serviceArea: seed.area,
                technicianName: technician.name,
                technicianEmail: seed.tech,
                technicianImage: '',
                technicianBio: technician.bio,
                approvalStatus: 'approved',
                isAvailable: true,
                createdAt: now,
                updatedAt: now,
            });
            service = await services.findOne({ _id: result.insertedId });
            servicesCreated += 1;
        }
        createdServices.push(service);
    }

    const bookingSeeds = [
        { serviceIndex: 4, customer: 'customer1@FixNest.com', status: 'requested', dayOffset: 2, address: '12 Oak Street, Apt 4B', problem: 'The AC is running but the room never cools down and the indoor unit is leaking water.' },
        { serviceIndex: 6, customer: 'customer2@FixNest.com', status: 'accepted', dayOffset: 4, address: '88 Maple Avenue', problem: 'The refrigerator stopped cooling overnight and the compressor makes a loud clicking noise.' },
        { serviceIndex: 7, customer: 'customer1@FixNest.com', status: 'accepted', dayOffset: 3, address: '12 Oak Street, Apt 4B', problem: 'The fridge door will not seal and cold air escapes around the whole frame.' },
        { serviceIndex: 8, customer: 'customer2@FixNest.com', status: 'accepted', dayOffset: 1, address: '88 Maple Avenue', problem: 'The smart TV screen is cracked on the left corner after it tipped over.' },
        { serviceIndex: 10, customer: 'customer1@FixNest.com', status: 'in-progress', dayOffset: 1, address: '12 Oak Street, Apt 4B', problem: 'The washing machine drum will not spin and there is a burning smell during the cycle.' },
        { serviceIndex: 12, customer: 'customer2@FixNest.com', status: 'completed', dayOffset: -2, address: '88 Maple Avenue', problem: 'Several wall sockets in the living room stopped working after a recent storm.' },
        { serviceIndex: 5, customer: 'customer1@FixNest.com', status: 'completed', dayOffset: -5, address: '12 Oak Street, Apt 4B', problem: 'The AC gas finished quickly and the outdoor unit keeps tripping the breaker.', paid: true },
        { serviceIndex: 9, customer: 'customer2@FixNest.com', status: 'rejected', dayOffset: 3, address: '88 Maple Avenue', problem: 'The TV has no power and the backlight flickers when it does turn on.' },
        { serviceIndex: 3, customer: 'customer1@FixNest.com', status: 'cancelled', dayOffset: 6, address: '12 Oak Street, Apt 4B', problem: 'The desktop keeps restarting and running very slowly after boot.' },
    ];

    let bookingsCreated = 0;
    for (const seed of bookingSeeds) {
        const service = createdServices[seed.serviceIndex];
        const customer = userByEmail[seed.customer];
        const exists = await bookings.findOne({ customerEmail: seed.customer, serviceId: service._id });
        if (exists) continue;

        const now = new Date();
        const statusHistory = buildHistory(seed.status);
        const stamp = (status) => statusHistory.find((entry) => entry.status === status)?.changedAt;
        const finalAmount = Number(service.basePrice);

        const doc = {
            serviceId: service._id,
            serviceTitle: service.title,
            serviceImage: service.image,
            category: service.category,
            basePrice: service.basePrice,
            technicianName: service.technicianName,
            technicianEmail: service.technicianEmail,
            customerName: customer.name,
            customerEmail: seed.customer,
            customerPhone: customer.phone,
            address: seed.address,
            preferredDate: new Date(now.getTime() + seed.dayOffset * 24 * 60 * 60 * 1000).toISOString(),
            problemDescription: seed.problem,
            status: seed.status,
            finalAmount,
            paymentStatus: seed.paid ? 'paid' : 'unpaid',
            statusHistory,
            createdAt: new Date(now.getTime() - 24 * 60 * 60 * 1000),
            updatedAt: now,
        };

        if (stamp('completed')) doc.completedAt = stamp('completed');
        if (seed.paid) {
            doc.paidAt = now;
            doc.paymentStatus = 'paid';
        }

        const result = await bookings.insertOne(doc);
        bookingsCreated += 1;

        if (seed.paid) {
            const transactionId = 'pi_seed_completed_1';
            if (!(await payments.findOne({ transactionId }))) {
                await payments.insertOne({
                    bookingId: result.insertedId,
                    serviceTitle: service.title,
                    customerName: customer.name,
                    customerEmail: seed.customer,
                    technicianName: service.technicianName,
                    technicianEmail: service.technicianEmail,
                    amount: service.basePrice,
                    currency: 'USD',
                    transactionId,
                    stripeSessionId: 'cs_seed_completed_1',
                    paymentStatus: 'paid',
                    paidAt: now,
                    createdAt: now,
                });
            }
        }
    }

    console.log(`[seed] Users ready: ${createdAccounts.length}, services created: ${servicesCreated}, bookings created: ${bookingsCreated}`);
    for (const account of createdAccounts) console.log(`  ${account.role.padEnd(11)} ${account.email} (${account.password})`);
}

// ---------- startup ----------
if (process.argv.includes('--seed')) {
    await seedDatabase();
    await client.close();
    process.exit(0);
}

app.listen(port, () => {
    console.log(`FixNest API is running on port ${port}`);
});

export default app;