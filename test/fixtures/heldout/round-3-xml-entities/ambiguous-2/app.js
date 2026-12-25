const express = require('express');
const saml = require('./routes/saml');

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use('/sso', saml);
app.listen(3000);
