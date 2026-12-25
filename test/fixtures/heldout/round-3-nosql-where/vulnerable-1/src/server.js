const express = require('express');
const connect = require('./db');
const passwordRoutes = require('./routes/password');

const app = express();
app.use(express.json());
app.use('/auth', passwordRoutes);

connect().then(() => app.listen(3000));
