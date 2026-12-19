'use strict'
// Language toggle for the static site (French default, English on request).
let language = 'fr'
try { language = localStorage.getItem('cyber-mouse.site.language') === 'en' ? 'en' : 'fr' } catch {}
try { const asked = new URLSearchParams(location.search).get('lang'); if (asked === 'en' || asked === 'fr') { language = asked; localStorage.setItem('cyber-mouse.site.language', asked) } } catch {}
function translate() {
  document.documentElement.lang = language
  document.querySelectorAll('[data-fr][data-en]').forEach(el => { el.textContent = el.dataset[language] })
  document.querySelectorAll('[data-href-fr][data-href-en]').forEach(el => { el.href = language === 'fr' ? el.dataset.hrefFr : el.dataset.hrefEn })
  document.title = language === 'fr' ? 'Cyber Mouse — Vos serveurs, une seule fenêtre.' : 'Cyber Mouse — Your servers, one window.'
  const langButton = document.querySelector('#language')
  if (langButton) { langButton.textContent = language === 'fr' ? 'EN' : 'FR'; langButton.setAttribute('aria-label', language === 'fr' ? 'Switch to English' : 'Passer en français') }
  const year = document.querySelector('#year'); if (year) year.textContent = new Date().getFullYear()
}
const langButton = document.querySelector('#language')
if (langButton) langButton.addEventListener('click', () => { language = language === 'fr' ? 'en' : 'fr'; try { localStorage.setItem('cyber-mouse.site.language', language) } catch {} translate() })
translate()
