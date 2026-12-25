function getToken() {
  return localStorage.getItem('token') || '';
}

function authHeaders(extra = {}) {
  const t = getToken();
  return t ? { ...extra, Authorization: 'Bearer ' + t } : extra;
}

// авто-вход: если есть токен в localStorage — восстанавливаем куку
(function autoAuth() {
  const t = getToken();
  if (t) {
    fetch('/api/me', { headers: authHeaders() })
      .then(r => r.ok ? r.json() : null)
      .catch(() => null);
  }
})();

document.addEventListener('DOMContentLoaded', async () => {
  // подгрузка новостей
  const grid = document.querySelector('.news-grid');
  if (grid) {
    const news = await fetch('/api/news').then(r => r.json()).catch(() => []);
    if (news.length) {
      grid.innerHTML = news.map(n => `
        <div class="news-card">
          <div class="news-top">
            <span class="news-date">${n.date || ''}</span>
            <span class="news-tag">${n.tag || ''}</span>
          </div>
          <h3>${n.title}</h3>
          <p>${n.text}</p>
        </div>`).join('');
    }
  }

  // если залогинен — меняем «Войти» на «Панель»
  const me = await fetch('/api/me', { headers: authHeaders() })
    .then(r => r.ok ? r.json() : null)
    .catch(() => null);
  if (me) {
    document.querySelectorAll('a[href="login.html"]').forEach(a => {
      a.href = 'admin.html';
      a.textContent = 'Панель';
    });
  }
});