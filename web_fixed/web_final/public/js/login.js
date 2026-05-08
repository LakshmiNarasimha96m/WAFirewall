// login.js — shows plain blocked message only, no attack details exposed to client

document.addEventListener('DOMContentLoaded', function() {
  var loginForm  = document.getElementById('loginForm');
  var messageBox = document.getElementById('messageBox');
  if (!loginForm || !messageBox) return;

  loginForm.addEventListener('submit', async function(e) {
    e.preventDefault();
    var username = (document.getElementById('username')?.value || '').trim();
    var password = document.getElementById('password')?.value || '';

    if (!username || !password) {
      messageBox.style.color = 'red';
      messageBox.textContent = 'Username and password are required.';
      return;
    }

    messageBox.style.color = '#555';
    messageBox.textContent = 'Logging in...';

    try {
      var response = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username, password: password })
      });
      var data = await response.json();

      // WAF blocked — plain message only, no details
      if (data.blocked === true) {
        messageBox.style.color = 'red';
        messageBox.textContent = '\uD83D\uDEA8 ' + (data.message || 'Your request was blocked by the security firewall.');
        return;
      }

      if (!response.ok) {
        messageBox.style.color = 'red';
        messageBox.textContent = data.error || 'Login failed.';
        return;
      }

      localStorage.setItem('vulnweb.username', data.username || username);
      messageBox.style.color = 'green';
      messageBox.textContent = data.message || 'Login successful.';
      setTimeout(function() { window.location.href = './index.html'; }, 800);
    } catch (err) {
      messageBox.style.color = 'red';
      messageBox.textContent = 'Unable to login at this time.';
    }
  });
});
