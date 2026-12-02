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
const database = connectedClient.db(process.env.MONGODB_DB || "fixmate");
const users = database.collection("users");
const services = database.collection("services");
const bookings = database.collection("bookings");
const payments = database.collection("payments");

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
                    data: { ...user, role: ['customer', 'technician'].includes(user.role) ? user.role : 'customer', plan: 'free' },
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
        if (session.payment_status === 'paid') await recordPaidCheckout(session);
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
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-jwt-secret';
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
    else if (decoded.id) user = await users.findOne({ _id: new ObjectId(decoded.id) });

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
app.get('/', (req, res) => res.send('FixMate API is running'));

app.get('/api/health', (req, res) => {
    res.send({ status: 'ok', service: 'fixmate-api', time: new Date().toISOString() });
});

// ---------- auth bridge ----------
app.get('/api/auth/token', async (req, res) => {
    const session = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session?.user) return res.status(401).send({ message: 'No active session' });
    const dbUser = await users.findOne({ _id: new ObjectId(session.user.id) });
    res.send({ token: signAccessToken(dbUser ?? session.user) });
});

app.get('/api/auth/me', async (req, res) => {
    const session = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session?.user) return res.status(401).send({ message: 'No active session' });
    const dbUser = await users.findOne({ _id: new ObjectId(session.user.id) });
    if (dbUser) { delete dbUser.password; delete dbUser.passwordHash; }
    res.send({ user: dbUser ?? session.user });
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
        query.$or = [
            { title: { $regex: req.query.search.trim(), $options: 'i' } },
            { category: { $regex: req.query.search.trim(), $options: 'i' } },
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
    res.send(result);
});

app.patch('/api/services/:id/availability', verifyToken, verifyTechnician, async (req, res) => {
    const query = { _id: new ObjectId(req.params.id) };
    const service = await services.findOne(query);
    if (!service) return res.status(404).send({ message: 'Service not found' });
    if (String(service.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }

    const requested = typeof req.body?.isAvailable === 'boolean' ? req.body.isAvailable : !service.isAvailable;
    const result = await services.updateOne(query, { $set: { isAvailable: requested, updatedAt: new Date() } });
    res.send(result);
});

app.get('/api/services/:id', async (req, res) => {
    const result = await services.findOne({
        _id: new ObjectId(req.params.id),
        approvalStatus: 'approved',
        isAvailable: true,
    });
    if (!result) return res.status(404).send({ message: 'Service not found' });
    res.send(result);
});

app.patch('/api/services/:id', verifyToken, verifyTechnician, async (req, res) => {
    const query = { _id: new ObjectId(req.params.id) };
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

    const result = await services.updateOne(query, { $set: { ...updates, approvalStatus: 'pending', updatedAt: new Date() } });
    res.send(result);
});

app.delete('/api/services/:id', verifyToken, verifyTechnician, async (req, res) => {
    const query = { _id: new ObjectId(req.params.id) };
    const service = await services.findOne(query);
    if (!service) return res.status(404).send({ message: 'Service not found' });
    if (String(service.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    const result = await services.deleteOne(query);
    res.send(result);
});

// ---------- bookings ----------
// Workflow: requested -> approved (admin) -> quoted (technician) ->
// quote-accepted (customer) -> in-progress -> completed -> paid.
// Only active states block a new request for the same service; completed,
// rejected and cancelled bookings free the customer to book again.
const ACTIVE_STATUSES = ['requested', 'approved', 'quoted', 'quote-accepted', 'in-progress'];
const CUSTOMER_CANCELLABLE = ['requested', 'approved', 'quoted', 'quote-accepted'];
const TECHNICIAN_TRANSITIONS = {
    'quote-accepted': ['in-progress'],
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

    const objectId = new ObjectId(serviceId);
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
        customerName: body.customerName || req.user.name || '',
        customerEmail: req.user.email,
        customerPhone: String(body.phone ?? body.customerPhone).trim(),
        address: String(body.address).trim(),
        preferredDate: new Date(body.preferredDate).toISOString(),
        problemDescription: String(body.problemDescription).trim(),
        status: 'requested',
        finalAmount: Number(service.basePrice),
        paymentStatus: 'unpaid',
        statusHistory: [{ status: 'requested', changedAt: now }],
        createdAt: now,
        updatedAt: now,
    };
    const result = await bookings.insertOne(doc);
    res.status(201).send({ ...doc, _id: result.insertedId });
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
    const query = { _id: new ObjectId(req.params.id) };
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
    });
    res.send(await bookings.findOne(query));
});

app.patch('/api/bookings/:id/status', verifyToken, verifyTechnician, async (req, res) => {
    const query = { _id: new ObjectId(req.params.id) };
    const booking = await bookings.findOne(query);
    if (!booking) return res.status(404).send({ message: 'Booking not found' });
    if (String(booking.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }

    const nextStatus = req.body.status;
    if (!TECHNICIAN_TRANSITIONS[booking.status]?.includes(nextStatus)) {
        return res.status(400).send({ message: `Cannot change status from "${booking.status}" to "${nextStatus}"` });
    }

    // The amount is locked once the customer accepts the technician's quote.
    if (!Number.isFinite(Number(booking.finalAmount)) || Number(booking.finalAmount) <= 0) {
        return res.status(400).send({ message: 'A valid quoted amount is required before work can proceed' });
    }

    const now = new Date();
    const statusHistory = appendHistory(booking, nextStatus, now);
    const updates = { status: nextStatus, statusHistory, updatedAt: now };
    if (nextStatus === 'in-progress') updates.workStartedAt = now;
    if (nextStatus === 'completed') updates.completedAt = now;

    await bookings.updateOne(query, { $set: updates });
    res.send(await bookings.findOne(query));
});

// Technician sends (or revises) the price quote after admin approval.
app.patch('/api/bookings/:id/quote', verifyToken, verifyTechnician, async (req, res) => {
    const query = { _id: new ObjectId(req.params.id) };
    const booking = await bookings.findOne(query);
    if (!booking) return res.status(404).send({ message: 'Booking not found' });
    if (String(booking.technicianEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    if (!['approved', 'quoted'].includes(booking.status)) {
        return res.status(400).send({ message: `A quote can only be sent after admin approval (current: "${booking.status}")` });
    }

    const amount = Number(req.body.amount ?? req.body.finalAmount);
    if (!Number.isFinite(amount) || amount <= 0) {
        return res.status(400).send({ message: 'Quote amount must be greater than 0' });
    }
    const note = String(req.body.note ?? req.body.quoteNote ?? '').trim();
    if (note.length > 500) return res.status(400).send({ message: 'Quote note must be 500 characters or fewer' });

    const now = new Date();
    const statusHistory = appendHistory(booking, 'quoted', now);
    await bookings.updateOne(query, {
        $set: {
            status: 'quoted',
            finalAmount: amount,
            quoteNote: note,
            quotedAt: now,
            quoteAcceptedAt: null,
            statusHistory,
            updatedAt: now,
        },
    });
    res.send(await bookings.findOne(query));
});

// Customer accepts the technician's quote so work can start.
app.patch('/api/bookings/:id/quote/accept', verifyToken, verifyCustomer, async (req, res) => {
    const query = { _id: new ObjectId(req.params.id) };
    const booking = await bookings.findOne(query);
    if (!booking) return res.status(404).send({ message: 'Booking not found' });
    if (String(booking.customerEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(403).send({ message: 'Forbidden' });
    }
    if (booking.status !== 'quoted') {
        return res.status(400).send({ message: `There is no open quote to accept (current: "${booking.status}")` });
    }

    const now = new Date();
    const statusHistory = appendHistory(booking, 'quote-accepted', now);
    await bookings.updateOne(query, {
        $set: { status: 'quote-accepted', quoteAcceptedAt: now, statusHistory, updatedAt: now },
    });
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

    const result = await users.updateOne({ _id: req.user._id }, { $set: { ...updates, updatedAt: new Date() } });
    res.send(result);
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

    const result = await users.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { role, updatedAt: new Date() } });
    res.send(result);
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
    const result = await services.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { approvalStatus, updatedAt: new Date() } });
    res.send(result);
});

app.get('/api/admin/bookings', verifyToken, verifyAdmin, async (req, res) => {
    const result = await bookings.find({}).sort({ createdAt: -1 }).toArray();
    res.send(result);
});

// Admin approves or rejects a customer request before the technician can quote.
app.patch('/api/admin/bookings/:id/approval', verifyToken, verifyAdmin, async (req, res) => {
    const status = req.body.status ?? req.body.approvalStatus;
    if (!['approved', 'rejected'].includes(status)) {
        return res.status(400).send({ message: 'status must be approved or rejected' });
    }

    const query = { _id: new ObjectId(req.params.id) };
    const booking = await bookings.findOne(query);
    if (!booking) return res.status(404).send({ message: 'Booking not found' });
    if (booking.status !== 'requested') {
        return res.status(400).send({ message: `Only requested bookings can be reviewed (current: "${booking.status}")` });
    }

    const now = new Date();
    const statusHistory = appendHistory(booking, status, now);
    const updates = {
        status,
        statusHistory,
        approvedBy: req.user.email,
        approvedAt: now,
        updatedAt: now,
    };
    if (status === 'rejected') {
        updates.rejectionReason = String(req.body.reason ?? '').trim().slice(0, 500);
    }

    await bookings.updateOne(query, { $set: updates });
    res.send(await bookings.findOne(query));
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
        if (file.mimetype?.startsWith('image/')) callback(null, true);
        else callback(new Error('Only image files are allowed'));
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
    if (!response.ok || !data?.success || !data?.data?.url) {
        return res.status(502).send({ message: data?.error?.message || 'Image upload failed' });
    }
    res.send({ url: data.data.url });
});

// ---------- payments ----------
async function recordPaidCheckout(session) {
    const stripeSessionId = session.id;
    const bookingId = session.metadata?.bookingId;
    if (!stripeSessionId || !bookingId) return null;

    const existing = await payments.findOne({ stripeSessionId });
    if (existing) return existing;

    const booking = await bookings.findOne({ _id: new ObjectId(bookingId) });
    if (!booking) return null;

    const amount = session.amount_total !== undefined && session.amount_total !== null
        ? Number(session.amount_total) / 100
        : Number(booking.finalAmount || 0);

    const doc = {
        bookingId: new ObjectId(bookingId),
        serviceTitle: booking.serviceTitle,
        customerName: booking.customerName,
        customerEmail: booking.customerEmail,
        technicianName: booking.technicianName,
        technicianEmail: booking.technicianEmail,
        amount,
        currency: (session.currency || 'usd').toUpperCase(),
        transactionId: session.payment_intent || stripeSessionId,
        stripeSessionId,
        paymentStatus: 'paid',
        paidAt: new Date(),
        createdAt: new Date(),
    };

    try {
        const paidAt = doc.paidAt;
        const result = await payments.insertOne(doc);
        await bookings.updateOne({ _id: new ObjectId(bookingId) }, {
            $set: { paymentStatus: 'paid', paidAt, updatedAt: new Date() },
        });
        return { ...doc, _id: result.insertedId };
    } catch (error) {
        if (error?.code === 11000) {
            const raced = await payments.findOne({ stripeSessionId });
            if (raced) return raced;
        }
        throw error;
    }
}

app.post('/api/payments/create-checkout-session', verifyToken, verifyCustomer, async (req, res) => {
    if (!stripe) return res.status(503).send({ message: 'Payments unavailable: STRIPE_SECRET_KEY not configured' });
    if (!req.body.bookingId) return res.status(400).send({ message: 'bookingId is required' });

    const objectId = new ObjectId(req.body.bookingId);
    const booking = await bookings.findOne({ _id: objectId });
    if (!booking || String(booking.customerEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
        return res.status(404).send({ message: 'Booking not found' });
    }
    if (booking.status !== 'completed') return res.status(400).send({ message: 'Booking must be completed before payment' });
    if (booking.paymentStatus === 'paid') return res.status(400).send({ message: 'Booking is already paid' });

    const unitAmount = Math.round(Number(booking.finalAmount) * 100);
    if (!Number.isFinite(unitAmount) || unitAmount <= 0) return res.status(400).send({ message: 'Invalid final amount' });

    const session = await stripe.checkout.sessions.create({
        mode: 'payment',
        line_items: [{
            quantity: 1,
            price_data: {
                currency: 'usd',
                unit_amount: unitAmount,
                product_data: { name: booking.serviceTitle || 'FixMate repair service' },
            },
        }],
        metadata: { bookingId: objectId.toString(), customerEmail: booking.customerEmail },
        success_url: `${process.env.CLIENT_URL || 'http://localhost:3000'}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.CLIENT_URL || 'http://localhost:3000'}/payment/cancel`,
    });

    res.send({ url: session.url });
});

app.get('/api/payments/verify', verifyToken, async (req, res) => {
    if (!stripe) return res.status(503).send({ message: 'Payments unavailable: STRIPE_SECRET_KEY not configured' });

    const sessionId = req.query.session_id;
    if (!sessionId) return res.status(400).send({ message: 'session_id is required' });

    const session = await stripe.checkout.sessions.retrieve(sessionId);
    if (req.user.role === 'customer' && session.metadata?.customerEmail) {
        if (String(session.metadata.customerEmail).toLowerCase() !== String(req.user.email).toLowerCase()) {
            return res.status(403).send({ message: 'This checkout session does not belong to you' });
        }
    }
    if (session.payment_status !== 'paid') return res.status(400).send({ message: 'Payment has not been completed' });

    const payment = await recordPaidCheckout(session);
    if (!payment) return res.status(404).send({ message: 'Booking for this checkout session was not found' });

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
    res.status(500).send({ message: err.message ?? 'Internal server error' });
});

// ---------- seed data ----------
const accounts = [
    { name: 'Ava Technician', email: 'tech1@fixmate.com', password: 'Tech123', role: 'technician', phone: '+1 555 0101', area: 'Downtown', bio: 'Certified smartphone and laptop repair specialist.' },
    { name: 'Noah Technician', email: 'tech2@fixmate.com', password: 'Tech123', role: 'technician', phone: '+1 555 0102', area: 'Westside', bio: 'Appliance and electrical repair expert.' },
    { name: 'FixMate Admin', email: process.env.ADMIN_EMAIL || 'admin@fixmate.com', password: process.env.ADMIN_PASSWORD || 'Admin123', role: 'admin', phone: '+1 555 0100', area: 'Central', bio: 'FixMate operations administrator.' },
    { name: 'Mia Customer', email: 'customer1@fixmate.com', password: 'Customer123', role: 'customer', phone: '+1 555 0201', area: 'Downtown', bio: '' },
    { name: 'Liam Customer', email: 'customer2@fixmate.com', password: 'Customer123', role: 'customer', phone: '+1 555 0202', area: 'Westside', bio: '' },
    { name: 'FixMate Admin', email: 'admin@gmail.com', password: '123456', role: 'admin', phone: '+1 555 0001', area: 'Central', bio: 'Demo admin account.' },
    { name: 'Rahim Technician', email: 'rahim@fixmate.com', password: '123456', role: 'technician', phone: '+1 555 0002', area: 'Downtown', bio: 'Demo technician account.' },
    { name: 'Mia Customer', email: 'customer@gmail.com', password: '123456', role: 'customer', phone: '+1 555 0003', area: 'Downtown', bio: '' },
];

const serviceSeeds = [
    { title: 'iPhone Screen Replacement', category: 'Smartphone', description: 'Cracked or unresponsive display replaced with genuine-grade panel.', price: 89, duration: '45-60 min', mode: 'Shop Drop-off', area: 'Downtown', tech: 'rahim@fixmate.com', image: 'https://images.unsplash.com/photo-1512941937669-90a1b58e7e9c?auto=format&fit=crop&w=900&q=80' },
    { title: 'Android Battery Replacement', category: 'Smartphone', description: 'Fast battery diagnostics and replacement with 6-month warranty.', price: 59, duration: '30-45 min', mode: 'Home Visit', area: 'Westside', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1598327105666-5b89351aff97?auto=format&fit=crop&w=900&q=80' },
    { title: 'Laptop Screen & Display Repair', category: 'Laptop & PC', description: 'Flickering, cracked or black laptop displays repaired same-day.', price: 129, duration: '1-2 hours', mode: 'Shop Drop-off', area: 'Downtown', tech: 'rahim@fixmate.com', image: 'https://images.unsplash.com/photo-1517336714731-489689fd1ca8?auto=format&fit=crop&w=900&q=80' },
    { title: 'Desktop PC Tune-Up & Virus Removal', category: 'Laptop & PC', description: 'System clean-up, malware removal and performance optimisation.', price: 75, duration: '1-2 hours', mode: 'Home Visit', area: 'Westside', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1587831990711-23ca6441447b?auto=format&fit=crop&w=900&q=80' },
    { title: 'Split AC Deep Cleaning & Servicing', category: 'AC', description: 'Indoor unit deep clean, coil treatment and airflow restoration.', price: 99, duration: '1-2 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1626654033368-73b0864b2e7d?auto=format&fit=crop&w=900&q=80' },
    { title: 'AC Gas Refill & Leak Repair', category: 'AC', description: 'Refrigerant leak detection and cooling performance test.', price: 145, duration: '2-3 hours', mode: 'Home Visit', area: 'Westside', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1615874959474-d609969a20ed?auto=format&fit=crop&w=900&q=80' },
    { title: 'Refrigerator Compressor Repair', category: 'Refrigerator', description: 'Cooling failure, compressor and thermostat repair.', price: 189, duration: '2-3 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1571175443880-49e1d25b2bc5?auto=format&fit=crop&w=900&q=80' },
    { title: 'Fridge Door Seal Replacement', category: 'Refrigerator', description: 'Worn gasket replacement to stop cold air leaks.', price: 79, duration: '45-60 min', mode: 'Home Visit', area: 'Westside', tech: 'rahim@fixmate.com', image: 'https://images.unsplash.com/photo-1556911220-bff31c812dba?auto=format&fit=crop&w=900&q=80' },
    { title: 'Smart TV Screen Repair', category: 'TV', description: 'LED/LCD panel repair for cracked screens and dead pixels.', price: 219, duration: '2-3 hours', mode: 'Home Visit', area: 'Downtown', tech: 'rahim@fixmate.com', image: 'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?auto=format&fit=crop&w=900&q=80' },
    { title: 'TV Power Board & Backlight Fix', category: 'TV', description: 'No-power and dim-screen issues repaired with genuine boards.', price: 115, duration: '1-2 hours', mode: 'Shop Drop-off', area: 'Westside', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1461151304267-38535e780c79?auto=format&fit=crop&w=900&q=80' },
    { title: 'Washing Machine Drum & Motor Repair', category: 'Washing Machine', description: 'Drum not spinning and drainage faults fixed.', price: 139, duration: '1-2 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1626806787461-102c1bfaaea1?auto=format&fit=crop&w=900&q=80' },
    { title: 'Washer Pump & Hose Replacement', category: 'Washing Machine', description: 'Leaking or clogged pumps and hoses replaced.', price: 85, duration: '60-90 min', mode: 'Home Visit', area: 'Westside', tech: 'rahim@fixmate.com', image: 'https://images.unsplash.com/photo-1604335399105-a0c585fd81a1?auto=format&fit=crop&w=900&q=80' },
    { title: 'Home Electrical Wiring Inspection', category: 'Electrical', description: 'Certified safety inspection and faulty socket replacement.', price: 95, duration: '1-2 hours', mode: 'Home Visit', area: 'Downtown', tech: 'tech2@fixmate.com', image: 'https://images.unsplash.com/photo-1621905251189-08b45d6a269e?auto=format&fit=crop&w=900&q=80' },
    { title: 'Circuit Breaker & Fuse Box Repair', category: 'Electrical', description: 'Tripping breakers and fuse box faults repaired.', price: 120, duration: '1-2 hours', mode: 'Home Visit', area: 'Westside', tech: 'rahim@fixmate.com', image: 'https://images.unsplash.com/photo-1504307651254-35680f356dfd?auto=format&fit=crop&w=900&q=80' },
];

const WORKFLOW_CHAIN = ['requested', 'approved', 'quoted', 'quote-accepted', 'in-progress', 'completed'];

function buildHistory(status) {
    // Backwards-compatible alias for the old "accepted" seed/status value.
    const normalized = status === 'accepted' ? 'approved' : status;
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
        { serviceIndex: 4, customer: 'customer1@fixmate.com', status: 'requested', dayOffset: 2, address: '12 Oak Street, Apt 4B', problem: 'The AC is running but the room never cools down and the indoor unit is leaking water.' },
        { serviceIndex: 6, customer: 'customer2@fixmate.com', status: 'approved', dayOffset: 4, address: '88 Maple Avenue', problem: 'The refrigerator stopped cooling overnight and the compressor makes a loud clicking noise.' },
        { serviceIndex: 7, customer: 'customer1@fixmate.com', status: 'quoted', dayOffset: 3, address: '12 Oak Street, Apt 4B', problem: 'The fridge door will not seal and cold air escapes around the whole frame.' },
        { serviceIndex: 8, customer: 'customer2@fixmate.com', status: 'quote-accepted', dayOffset: 1, address: '88 Maple Avenue', problem: 'The smart TV screen is cracked on the left corner after it tipped over.' },
        { serviceIndex: 10, customer: 'customer1@fixmate.com', status: 'in-progress', dayOffset: 1, address: '12 Oak Street, Apt 4B', problem: 'The washing machine drum will not spin and there is a burning smell during the cycle.' },
        { serviceIndex: 12, customer: 'customer2@fixmate.com', status: 'completed', dayOffset: -2, address: '88 Maple Avenue', problem: 'Several wall sockets in the living room stopped working after a recent storm.' },
        { serviceIndex: 5, customer: 'customer1@fixmate.com', status: 'completed', dayOffset: -5, address: '12 Oak Street, Apt 4B', problem: 'The AC gas finished quickly and the outdoor unit keeps tripping the breaker.', paid: true },
        { serviceIndex: 9, customer: 'customer2@fixmate.com', status: 'rejected', dayOffset: 3, address: '88 Maple Avenue', problem: 'The TV has no power and the backlight flickers when it does turn on.' },
        { serviceIndex: 3, customer: 'customer1@fixmate.com', status: 'cancelled', dayOffset: 6, address: '12 Oak Street, Apt 4B', problem: 'The desktop keeps restarting and running very slowly after boot.' },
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
        const adminEmail = process.env.ADMIN_EMAIL || 'admin@fixmate.com';
        const quotedAmount = Number(service.basePrice);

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
            status: seed.status === 'accepted' ? 'approved' : seed.status,
            finalAmount: quotedAmount,
            paymentStatus: seed.paid ? 'paid' : 'unpaid',
            statusHistory,
            createdAt: new Date(now.getTime() - 24 * 60 * 60 * 1000),
            updatedAt: now,
        };

        if (stamp('approved')) {
            doc.approvedBy = adminEmail;
            doc.approvedAt = stamp('approved');
        }
        if (stamp('quoted')) {
            doc.quoteNote = 'Includes parts, labour and a 30-day workmanship warranty.';
            doc.quotedAt = stamp('quoted');
        }
        if (stamp('quote-accepted')) doc.quoteAcceptedAt = stamp('quote-accepted');
        if (stamp('in-progress')) doc.workStartedAt = stamp('in-progress');
        if (stamp('completed')) doc.completedAt = stamp('completed');
        if (seed.paid) doc.paidAt = now;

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
    console.log(`FixMate API is running on port ${port}`);
});

export default app;