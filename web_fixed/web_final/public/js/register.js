// register.js — shows plain blocked message only, no attack details exposed to client

document.addEventListener('DOMContentLoaded', function() {
  var registerForm = document.getElementById('registerForm');
  var messageBox   = document.getElementById('messageBox');
  if (!registerForm || !messageBox) return;

  registerForm.addEventListener('submit', async function(e) {
    e.preventDefault();
    var username = (document.getElementById('username')?.value || '').trim();
    var email    = (document.getElementById('email')?.value    || '').trim();
    var password = document.getElementById('password')?.value || '';

    if (!username || !email || !password) {
      messageBox.style.color = 'red';
      messageBox.textContent = 'All fields are required.';
      return;
    }

    messageBox.style.color = '#555';
    messageBox.textContent = 'Registering...';

    try {
      var response = await fetch('/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username, email: email, password: password })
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
        messageBox.textContent = data.error || 'Registration failed.';
        return;
      }

      messageBox.style.color = 'green';
      messageBox.textContent = data.message || 'Registration successful!';
      setTimeout(function() { window.location.href = './login.html'; }, 1000);
    } catch (err) {
      messageBox.style.color = 'red';
      messageBox.textContent = 'Unable to register at this time.';
    }
  });
});
