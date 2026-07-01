// PhishGuard Popup Script

document.getElementById('analyze-btn').addEventListener('click', async () => {
  const btn = document.getElementById('analyze-btn');
  btn.textContent = '⟳ Analiziram...';
  btn.disabled = true;
  
  // Send message to content script to analyze current email
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  
  chrome.tabs.sendMessage(tab.id, { action: 'analyze_current' }, (response) => {
    setTimeout(() => {
      btn.textContent = '✓ Gotovo';
      setTimeout(() => {
        btn.textContent = '⟶ Analiziraj Trenutni Email';
        btn.disabled = false;
      }, 1000);
    }, 500);
  });
});

// Check backend connection
async function checkBackend() {
  try {
    const response = await fetch('http://localhost:8005/api/v1/health');
    if (response.ok) {
      document.getElementById('status').innerHTML = '✅ Aktivno — Štiti vas';
      document.getElementById('status').className = 'status-value active';
    } else {
      throw new Error('Backend offline');
    }
  } catch (error) {
    document.getElementById('status').innerHTML = '❌ Backend nije dostupan';
    document.getElementById('status').className = 'status-value inactive';
  }
}

checkBackend();
setInterval(checkBackend, 5000);
