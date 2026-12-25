import mongoose from 'mongoose';
export default mongoose.model('Account', new mongoose.Schema({ email: String, plan: { type: String } }));
