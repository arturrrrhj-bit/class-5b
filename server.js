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

let users = readJSON('users.json', null);
if (!users) {
  users = [
    { id: 1, username: 'tatyana', role: 'teacher', name: 'Татьяна Борисовна',
      pass: bcrypt.hashSync('teacher123', 10) },
    { id: 2, username: 'amelie', role: 'counselor', name: 'Амели Раджабли',
      pass: bcrypt.hashSync('counselor123', 10) },
    { id: 3, username: 'student', role: 'student', name: 'Ученик',
      pass: bcrypt.hashSync('student123', 10) }
  ];
  writeJSON('users.json', users);
}

let news = readJSON('news.json', [
  { id: 1, date: '1 сентября', tag: 'старт', title: 'С Днём знаний!',
    text: 'Поздравляем всех с началом учебного года.', author: 'Татьяна Борисовна', createdAt: Date.now() }
]);

function auth(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Не авторизован' });
  try { req.user = jwt.verify(token, SECRET); next(); }
  catch { return res.status(401).json({ error: 'Токен недействителен' }); }
}
function canPost(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Не авторизован' });
  if (req.user.role === 'student') return res.status(403).json({ error: 'Только учитель или вожатая' });
  next();
}

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);
  if (!user || !bcrypt.compareSync(password, user.pass))
    return res.status(400).json({ error: 'Неверный логин или пароль' });

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role, name: user.name },
    SECRET, { expiresIn: '7d' }
  );
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 7*24*3600*1000 });
  res.json({ id: user.id, username: user.username, role: user.role, name: user.name });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => res.json(req.user));
app.get('/api/news', (req, res) => res.json(news));

app.post('/api/news', auth, canPost, (req, res) => {
  const { date, tag, title, text } = req.body;
  if (!title || !text) return res.status(400).json({ error: 'Нужны заголовок и текст' });
  const item = { id: Date.now(), date: date || '', tag: tag || 'новость',
    title, text, author: req.user.name, createdAt: Date.now() };
  news.unshift(item);
  writeJSON('news.json', news);
  res.json(item);
});

app.delete('/api/news/:id', auth, canPost, (req, res) => {
  const id = +req.params.id;
  news = news.filter(n => n.id !== id);
  writeJSON('news.json', news);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`Сайт класса: http://localhost:${PORT}`));
