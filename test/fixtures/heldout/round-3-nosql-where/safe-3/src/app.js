const express = require('express');
require('./db');
const sessions = require('./routes/sessions');

const app = express();
app.use(express.json());
app.use(sessions);
app.listen(process.env.PORT || 3000);
