const express = require('express');
const multer = require('multer');
const { importInvoice } = require('./invoices/importInvoice');

const app = express();
const upload = multer({ storage: multer.memoryStorage() });

app.post('/invoices', upload.single('invoice'), importInvoice);
app.listen(3000);
