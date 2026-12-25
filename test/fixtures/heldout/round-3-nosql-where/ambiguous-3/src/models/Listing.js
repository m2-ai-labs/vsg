const { Schema, model } = require('mongoose');

module.exports = model('Listing', new Schema({ city: String, rooms: Number, active: Boolean }));
