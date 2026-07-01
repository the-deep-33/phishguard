// PhishGuard Background Service Worker

console.log('🛡️ PhishGuard background service worker loaded');

// Listen for extension install
chrome.runtime.onInstalled.addListener(() => {
  console.log('PhishGuard installed!');
});

// Keep service worker alive
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  console.log('Message received:', request);
  sendResponse({ received: true });
  return true;
});
