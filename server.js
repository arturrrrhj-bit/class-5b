const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = process.env.PORT || 3000;
// на Railway данные лежат на томе, чтобы переживать деплои
const DATA = process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, 'data');
const SECRET = process.env.JWT_SECRET || storedSecret();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

// случайный ключ сессий: создаётся один раз и хранится вместе с данными
function storedSecret() {
  const file = path.join(DATA, 'jwt-secret');
  try {
    const saved = fs.readFileSync(file, 'utf8');
    if (saved) return saved;
  } catch (e) { if (e.code !== 'ENOENT') throw e; }
  const secret = crypto.randomBytes(48).toString('hex');
  fs.mkdirSync(DATA, { recursive: true });
  fs.writeFileSync(file, secret, { mode: 0o600 });
  return secret;
}

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

function readJSON(file, fallback) {
  try { return JSON.parse(fs.readFileSync(path.join(DATA, file), 'utf8')); }
  catch { return fallback; }
}
function writeJSON(file, data) {
  fs.mkdirSync(DATA, { recursive: true });
  fs.writeFileSync(path.join(DATA, file), JSON.stringify(data, null, 2));
}

// ---------- пользователи ----------
let users = readJSON('users.json', []);

// пароль администратора задаётся только переменной ADMIN_PASSWORD
if (ADMIN_PASSWORD) {
  let admin = users.find(u => u.username === 'admin');
  if (!admin) {
    admin = { id: 1, username: 'admin', name: 'Администратор' };
    users.push(admin);
  }
  if (admin.role !== 'admin' || !admin.pass || !bcrypt.compareSync(ADMIN_PASSWORD, admin.pass)) {
    admin.role = 'admin';
    admin.pass = bcrypt.hashSync(ADMIN_PASSWORD, 10);
    writeJSON('users.json', users);
  }
} else if (!users.some(u => u.role === 'admin')) {
  console.warn('ADMIN_PASSWORD не задан: учётная запись администратора не создана');
}

let news = readJSON('news.json', [
  { id: 1, date: '1 сентября', tag: 'старт', title: 'С Днём знаний!',
    text: 'Поздравляем всех с началом учебного года.', author: 'Татьяна Борисовна', createdAt: Date.now() }
]);

let settings = readJSON('settings.json', {
  className: '5 «Б»',
  teacher: 'Татьяна Борисовна',
  counselor: 'Амели Раджабли',
  year: '2026–2027'
});

// ---------- middleware ----------
function auth(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Не авторизован' });
  let session;
  try { session = jwt.verify(token, SECRET); }
  catch { return res.status(401).json({ error: 'Токен недействителен' }); }
  // удалённые пользователи теряют доступ, роль берётся актуальная
  const user = users.find(u => u.id === session.id);
  if (!user) return res.status(401).json({ error: 'Не авторизован' });
  req.user = { id: user.id, username: user.username, role: user.role, name: user.name };
  next();
}
function role(...allowed) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Не авторизован' });
    if (!allowed.includes(req.user.role)) return res.status(403).json({ error: 'Нет доступа' });
    next();
  };
}

// ---------- auth ----------
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);
  if (!users.some(u => u.role === 'admin'))
    return res.status(503).json({ error: 'Вход не настроен: задайте переменную ADMIN_PASSWORD' });
  if (!user || !bcrypt.compareSync(password, user.pass))
    return res.status(400).json({ error: 'Неверный логин или пароль' });

  // сессия навсегда — 10 лет и постоянная кука
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role, name: user.name },
    SECRET, { expiresIn: '3650d' }
  );
  res.cookie('token', token, {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 10 * 365 * 24 * 3600 * 1000,
    path: '/'
  });
  res.json({ id: user.id, username: user.username, role: user.role, name: user.name });
});

// выход — только по подтверждению пароля
app.post('/api/logout', auth, (req, res) => {
  const { password } = req.body || {};
  if (!password) return res.status(400).json({ error: 'Введите пароль для выхода' });
  const user = users.find(u => u.id === req.user.id);
  if (!user || !bcrypt.compareSync(password, user.pass))
    return res.status(400).json({ error: 'Неверный пароль' });
  res.clearCookie('token', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => res.json(req.user));

// ---------- личный профиль ----------
app.put('/api/profile', auth, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'Не найден' });
  const { name, oldPassword, newPassword } = req.body;

  if (newPassword) {
    if (!oldPassword || !bcrypt.compareSync(oldPassword, user.pass))
      return res.status(400).json({ error: 'Неверный текущий пароль' });
    user.pass = bcrypt.hashSync(newPassword, 10);
  }
  if (name) user.name = name;
  writeJSON('users.json', users);

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role, name: user.name },
    SECRET, { expiresIn: '3650d' }
  );
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 10*365*24*3600*1000, path: '/' });
  res.json({ id: user.id, username: user.username, role: user.role, name: user.name });
});

// ---------- users (админ) ----------
app.get('/api/users', auth, role('admin'), (req, res) => {
  res.json(users.map(u => ({ id: u.id, username: u.username, role: u.role, name: u.name })));
});

app.post('/api/users', auth, role('admin'), (req, res) => {
  const { username, password, role: r, name } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Нужны логин и пароль' });
  if (users.some(u => u.username === username)) return res.status(400).json({ error: 'Логин занят' });
  const user = {
    id: Date.now(), username, role: r || 'student', name: name || username,
    pass: bcrypt.hashSync(password, 10)
  };
  users.push(user);
  writeJSON('users.json', users);
  res.json({ id: user.id, username: user.username, role: user.role, name: user.name });
});

app.put('/api/users/:id', auth, role('admin'), (req, res) => {
  const id = +req.params.id;
  const user = users.find(u => u.id === id);
  if (!user) return res.status(404).json({ error: 'Не найден' });
  const { name, role: r, password } = req.body;
  if (name !== undefined) user.name = name;
  if (r !== undefined) user.role = r;
  if (password) user.pass = bcrypt.hashSync(password, 10);
  writeJSON('users.json', users);
  res.json({ id: user.id, username: user.username, role: user.role, name: user.name });
});

app.delete('/api/users/:id', auth, role('admin'), (req, res) => {
  const id = +req.params.id;
  if (id === req.user.id) return res.status(400).json({ error: 'Нельзя удалить себя' });
  users = users.filter(u => u.id !== id);
  writeJSON('users.json', users);
  res.json({ ok: true });
});

// ---------- news ----------
app.get('/api/news', (req, res) => res.json(news));

app.post('/api/news', auth, role('admin', 'teacher', 'counselor'), (req, res) => {
  const { date, tag, title, text } = req.body;
  if (!title || !text) return res.status(400).json({ error: 'Нужны заголовок и текст' });
  const item = { id: Date.now(), date: date || '', tag: tag || 'новость',
    title, text, author: req.user.name, createdAt: Date.now() };
  news.unshift(item);
  writeJSON('news.json', news);
  res.json(item);
});

app.delete('/api/news/:id', auth, role('admin', 'teacher', 'counselor'), (req, res) => {
  const id = +req.params.id;
  news = news.filter(n => n.id !== id);
  writeJSON('news.json', news);
  res.json({ ok: true });
});

// ---------- settings ----------
app.get('/api/settings', (req, res) => res.json(settings));

app.put('/api/settings', auth, role('admin'), (req, res) => {
  settings = { ...settings, ...req.body };
  writeJSON('settings.json', settings);
  res.json(settings);
});

app.listen(PORT, () => console.log(`Сайт класса: http://localhost:${PORT}`));
