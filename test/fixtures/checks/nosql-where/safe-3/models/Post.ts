import mongoose from 'mongoose';
export default mongoose.model('Post', new mongoose.Schema({ slug: String }));
