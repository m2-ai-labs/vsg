const cors = require('cors');
const app = require('express')();
app.use(cors({ origin: [process.env.APP_URL, /^https:\/\/.*\.example\.com$/], credentials: true }));
