const mongoose = require('mongoose');

mongoose.set('sanitizeFilter', true);
mongoose.connect(process.env.MONGO_URL);
