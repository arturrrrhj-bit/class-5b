const express = require('express');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'change-me-in-prod';
const DATA = path.join(__dirname, 'data');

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
let users = readJSON('users.json', null);
if (!users || !users.some(u => u.role === 'admin')) {
  users = [
    { id: 1, username: 'admin', role: 'admin', name: 'Администратор',
      pass: bcrypt.hashSync('admin123', 10) },
    { id: 2, username: 'tatyana', role: 'teacher', name: 'Татьяна Борисовна',
      pass: bcrypt.hashSync('teacher123', 10) },
    { id: 3, username: 'amelie', role: 'counselor', name: 'Амели Раджабли',
      pass: bcrypt.hashSync('counselor123', 10) },
    { id: 4, username: 'student', role: 'student', name: 'Ученик',
      pass: bcrypt.hashSync('student123', 10) }
  ];
  writeJSON('users.json', users);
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
  try { req.user = jwt.verify(token, SECRET); next(); }
  catch { return res.status(401).json({ error: 'Токен недействителен' }); }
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
