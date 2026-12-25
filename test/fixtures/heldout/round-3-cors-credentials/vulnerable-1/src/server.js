const express = require('express');
const session = require('express-session');
const crossOrigin = require('./middleware/crossOrigin');

const app = express();
app.use(crossOrigin);
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.get('/me', (req, res) => res.json(req.session.user ?? null));
app.listen(4000);
