// search.js — handles search, shows plain block message only (no attack details)

async function performSearch(query) {
  var messageBox       = document.getElementById('messageBox');
  var resultsContainer = document.getElementById('searchResults');
  if (!messageBox || !resultsContainer) return;

  messageBox.textContent = 'Searching...';
  messageBox.style.color = '#555';
  resultsContainer.innerHTML = '';

  try {
    var response = await fetch('/api/search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ searchFor: query })
    });
    var data = await response.json();

    // WAF blocked — show simple message only, NO attack details
    if (data.blocked === true) {
      messageBox.style.color = 'red';
      messageBox.textContent = '\uD83D\uDEA8 ' + (data.message || 'Your request was blocked by the security firewall.');
      return;
    }

    if (data.error) {
      messageBox.style.color = 'red';
      messageBox.textContent = data.error;
      return;
    }

    messageBox.textContent = '';
    if (data.results && data.results.length) {
      var heading = document.createElement('h2');
      heading.textContent = 'Search Results for: ' + data.searchTerm;
      resultsContainer.appendChild(heading);
      data.results.forEach(function(item) {
        var div = document.createElement('div');
        div.className = 'story';
        div.innerHTML = '<h3>' + escHtml(item.title) + '</h3><p>' + escHtml(item.description) + '</p>';
        resultsContainer.appendChild(div);
      });
    } else {
      messageBox.style.color = '#555';
      messageBox.textContent = 'No results found.';
    }
  } catch (err) {
    messageBox.style.color = 'red';
    messageBox.textContent = 'Unable to complete search. Please try again later.';
  }
}

function escHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

document.addEventListener('DOMContentLoaded', function() {
  var searchForm  = document.getElementById('searchForm');
  var searchInput = document.getElementById('searchFor');

  var params = new URLSearchParams(window.location.search);
  var query  = params.get('q');
  if (query && searchInput) {
    searchInput.value = query;
    performSearch(query);
  }

  if (searchForm) {
    searchForm.addEventListener('submit', function(e) {
      e.preventDefault();
      var value = searchInput ? searchInput.value.trim() : '';
      if (value) performSearch(value);
    });
  }
});
