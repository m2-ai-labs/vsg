const express = require('express');
const cors = require('cors');

const app = express();

if (process.env.NODE_ENV === 'development') {
  app.use(cors({ origin: true, credentials: true }));
} else {
  app.use(cors({ origin: 'https://app.acme.io', credentials: true }));
}

module.exports = app;
