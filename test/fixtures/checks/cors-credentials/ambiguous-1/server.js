const cors = require('cors');
const app = require('express')();
const origins = process.env.CORS_ORIGINS?.split(',');
app.use(cors({ origin: origins, credentials: true }));
