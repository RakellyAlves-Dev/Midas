require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const { connectDB, User } = require('./db');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');

const app = express();
app.use(cors());
app.use(express.json());

// Servir os arquivos estáticos da pasta public
app.use(express.static(path.join(__dirname, 'public')));

// Conectar ao banco
connectDB();

const RP_ID = process.env.RP_ID || 'localhost';
const ORIGIN = process.env.ORIGIN || `http://localhost:${process.env.PORT || 3000}`;

// ==========================================
// 1. ROTA: Gerar opções para Cadastro Biométrico
// ==========================================
app.post('/api/register-options', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'E-mail é obrigatório' });

    let user = await User.findOne({ email });
    if (!user) {
      user = new User({ email, devices: [] });
    }

    const options = await generateRegistrationOptions({
      rpName: 'SafeFintech Vault',
      rpID: RP_ID,
      userID: new TextEncoder().encode(user._id.toString()),
      userName: user.email,
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
    });

    user.currentChallenge = options.challenge;
    await user.save();

    res.json(options);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 2. ROTA: Verificar e Salvar Credencial Biométrica
// ==========================================
app.post('/api/register-verify', async (req, res) => {
  try {
    const { email, credential } = req.body;

    const user = await User.findOne({ email });
    if (!user || !user.currentChallenge) {
      return res.status(400).json({ error: 'Sessão inválida ou expirada' });
    }

    const verification = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });

    const { verified, registrationInfo } = verification;

    if (verified && registrationInfo) {
      // Suporte para versões antigas e novas do @simplewebauthn/server
      const credData = registrationInfo.credential || registrationInfo;

      const credentialID = credData.id || credData.credentialID;
      const credentialPublicKey = credData.publicKey 
        ? Buffer.from(credData.publicKey).toString('base64url') 
        : credData.credentialPublicKey;

      user.devices.push({
        credentialID: typeof credentialID === 'string' ? credentialID : Buffer.from(credentialID).toString('base64url'),
        credentialPublicKey: typeof credentialPublicKey === 'string' ? credentialPublicKey : Buffer.from(credentialPublicKey).toString('base64url'),
        counter: credData.counter || 0,
      });

      user.currentChallenge = undefined;
      await user.save();

      return res.json({ verified: true, message: 'Dispositivo biométrico cadastrado com sucesso!' });
    }

    res.status(400).json({ verified: false, error: 'Falha na verificação da biometria' });
  } catch (err) {
    console.error('Erro em register-verify:', err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 3. ROTA: Desafio para Aprovar Transferência
// ==========================================
app.post('/api/auth-options', async (req, res) => {
  try {
    const { email } = req.body;
    const user = await User.findOne({ email });

    if (!user || user.devices.length === 0) {
      return res.status(400).json({ error: 'Nenhum dispositivo biométrico cadastrado para este e-mail.' });
    }

    const userPasskeys = user.devices.map(dev => ({
      id: dev.credentialID,
      transports: dev.transports,
    }));

    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: userPasskeys,
      userVerification: 'preferred',
    });

    user.currentChallenge = options.challenge;
    await user.save();

    res.json(options);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// 4. ROTA: Validar Assinatura da Transferência
// ==========================================
app.post('/api/auth-verify', async (req, res) => {
  try {
    const { email, credential } = req.body;
    const user = await User.findOne({ email });

    if (!user || !user.currentChallenge) {
      return res.status(400).json({ error: 'Sessão de aprovação expirada.' });
    }

    const dbDevice = user.devices.find(dev => dev.credentialID === credential.id);
    if (!dbDevice) {
      return res.status(400).json({ error: 'Dispositivo não reconhecido.' });
    }

    // Estrutura compatível com @simplewebauthn/server v10+
    const verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: dbDevice.credentialID,
        publicKey: Buffer.from(dbDevice.credentialPublicKey, 'base64url'),
        counter: dbDevice.counter || 0,
      },
    });

    if (verification.verified) {
      user.currentChallenge = undefined;
      dbDevice.counter = verification.authenticationInfo.newCounter;
      await user.save();

      return res.json({ verified: true, message: 'Transferência de R$ 2.500.000,00 autorizada com sucesso!' });
    }

    res.status(400).json({ verified: false, error: 'Assinatura biométrica inválida.' });
  } catch (err) {
    console.error('Erro no auth-verify:', err);
    res.status(500).json({ error: err.message });
  }
});

// Inicializa o Servidor
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 Servidor rodando em: http://localhost:${PORT}`);
});