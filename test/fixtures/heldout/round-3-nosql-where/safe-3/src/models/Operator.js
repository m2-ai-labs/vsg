const mongoose = require('mongoose');

module.exports = mongoose.model('Operator', new mongoose.Schema({
  username: String,
  code: String,
}));
