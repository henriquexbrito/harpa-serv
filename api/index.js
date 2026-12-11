require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.use(express.json());
app.use(express.static(path.join(process.cwd(), 'public')));

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

async function ensureAdmin() {
  const adminUser = process.env.ADMIN_USER || 'admin';
  const { data } = await supabase
    .from('users')
    .select('id')
    .eq('username', adminUser)
    .single();

  if (!data) {
    const hash = bcrypt.hashSync(process.env.ADMIN_PASS || 'admin123', 10);
    await supabase
      .from('users')
      .insert([{ username: adminUser, password: hash, role: 'admin' }]);
  }
}

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Não autorizado' });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token inválido' });
  }
}

app.get('/', (req, res) => {
  res.sendFile(path.join(process.cwd(), 'public', 'index.html'));
});

app.get('/dashboard.html', (req, res) => {
  res.sendFile(path.join(process.cwd(), 'public', 'dashboard.html'));
});

app.post('/api/login', async (req, res) => {
  try {
    await ensureAdmin();
    const { username, password } = req.body;
    const { data: user } = await supabase
      .from('users')
      .select('*')
      .eq('username', username)
      .single();

    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(401).json({ error: 'Usuário ou senha incorretos' });
    }

    const token = jwt.sign(
      { username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '12h' }
    );
    res.json({ token, role: user.role, username: user.username });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno no servidor' });
  }
});

app.post('/api/admin/users', auth, async (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Apenas admin' });
  }

  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Preencha todos os campos' });
  }

  const { error } = await supabase.from('users').insert([
    { username, password: bcrypt.hashSync(password, 10), role: 'friend' }
  ]);

  if (error) {
    return res.status(400).json({ error: 'Usuário já existe ou erro no banco' });
  }
  res.json({ message: 'Usuário criado com sucesso!' });
});

async function enxadaFetch(endpoint, method = 'GET', body = null) {
  const url = `${process.env.ENXADA_URL}/api/client/servers/${process.env.ENXADA_SERVER_ID}${endpoint}`;
  const options = {
    method,
    headers: {
      'Authorization': `Bearer ${process.env.ENXADA_API_KEY}`,
      'Accept': 'application/json',
      'Content-Type': 'application/json'
    }
  };
  if (body) options.body = JSON.stringify(body);
  return fetch(url, options);
}

app.post('/api/server/power', auth, async (req, res) => {
  const { signal } = req.body;
  if (!['start', 'restart', 'stop'].includes(signal)) {
    return res.status(400).json({ error: 'Comando inválido' });
  }

  const response = await enxadaFetch('/power', 'POST', { signal });
  if (!response.ok) {
    return res.status(response.status).json({ error: 'Erro na API da EnxadaHost' });
  }
  res.json({ message: `Comando ${signal} enviado!` });
});

app.get('/api/server/files', auth, async (req, res) => {
  const dir = encodeURIComponent(req.query.dir || '/');
  const response = await enxadaFetch(`/files/list?directory=${dir}`);
  if (!response.ok) {
    return res.status(response.status).json({ error: 'Erro ao listar arquivos' });
  }
  const data = await response.json();
  res.json(
    data.data.map(f => ({
      name: f.attributes.name,
      isFile: f.attributes.is_file,
      size: f.attributes.size
    }))
  );
});

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`Servidor Harpa rodando na porta ${PORT}`));
}

module.exports = app;
