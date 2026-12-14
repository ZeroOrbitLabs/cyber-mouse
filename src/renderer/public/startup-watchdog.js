// Classic (non-module) watchdog: module scripts can be refused (CORS) while
// this still runs. If the Vue app has not mounted in time, turn the static
// fallback into a visible error with a retry instead of a blank window.
;(function () {
  var deadline = Date.now() + 15000
  function check() {
    if (document.body && document.body.dataset.mounted === 'true') return
    if (Date.now() < deadline) {
      setTimeout(check, 500)
      return
    }
    var status = document.getElementById('startup-status')
    var retry = document.getElementById('startup-retry')
    if (status) status.textContent = 'Cyber Mouse could not start its interface. Your servers and settings are untouched.'
    if (retry) {
      retry.hidden = false
      retry.addEventListener('click', function () {
        location.reload()
      })
    }
  }
  check()
})()
