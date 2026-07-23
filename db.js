const mongoose = require('mongoose');

// Conectar ao MongoDB
const connectDB = async () => {
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    console.log('✅ Conectado ao MongoDB com sucesso!');
  } catch (error) {
    console.error('❌ Erro ao conectar no MongoDB:', error.message);
    process.exit(1);
  }
};

// Schema do Diretor / Usuário
// IMPORTANTE: NUNCA guardamos impressões digitais, apenas a Chave Pública e o ID da Credencial!
const UserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  currentChallenge: { type: String }, // Desafio temporário para validação WebAuthn
  devices: [
    {
      credentialID: { type: String, required: true },
      credentialPublicKey: { type: String, required: true },
      counter: { type: Number, default: 0 },
      transports: [String]
    }
  ]
});

const User = mongoose.model('User', UserSchema);

module.exports = { connectDB, User };