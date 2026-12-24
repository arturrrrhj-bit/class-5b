document.addEventListener('DOMContentLoaded', async () => {
  const grid = document.querySelector('.news-grid');
  if (!grid) return;
  const news = await fetch('/api/news').then(r => r.json()).catch(() => []);
  if (!news.length) return;
  grid.innerHTML = news.map(n => `
    <div class="news-card">
      <div class="news-top"><span class="news-date">${n.date || ''}</span><span class="news-tag">${n.tag || ''}</span></div>
      <h3>${n.title}</h3>
      <p>${n.text}</p>
    </div>`).join('');
});
