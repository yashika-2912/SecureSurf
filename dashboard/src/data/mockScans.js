export const mockScans = [
  {
    id: 1,
    url: "https://secure-paypal-login.com/verify",
    status: "malicious",
    confidence: 98.7,
    time: "May 22, 2026 10:30 AM",
    reason: "Suspicious keywords and deceptive domain"
  },
  {
    id: 2,
    url: "https://www.google.com",
    status: "safe",
    confidence: 99.4,
    time: "May 22, 2026 10:25 AM",
    reason: "No high-risk lexical indicators"
  },
  {
    id: 3,
    url: "http://free-gift-card.net/win",
    status: "malicious",
    confidence: 96.4,
    time: "May 22, 2026 10:20 AM",
    reason: "No HTTPS and suspicious lure pattern"
  },
  {
    id: 4,
    url: "https://github.com",
    status: "safe",
    confidence: 99.0,
    time: "May 22, 2026 10:15 AM",
    reason: "Recognizable domain structure"
  },
  {
    id: 5,
    url: "http://update-your-account-info.net",
    status: "malicious",
    confidence: 97.1,
    time: "May 22, 2026 10:10 AM",
    reason: "Account update keywords and no HTTPS"
  },
  {
    id: 6,
    url: "https://login.example-support.help",
    status: "suspicious",
    confidence: 68.2,
    time: "May 22, 2026 10:05 AM",
    reason: "Login keyword and uncommon domain pattern"
  },
  {
    id: 7,
    url: "https://www.microsoft.com/security",
    status: "safe",
    confidence: 98.8,
    time: "May 22, 2026 09:58 AM",
    reason: "Secure scheme and normal domain"
  },
  {
    id: 8,
    url: "http://192.168.1.25/login",
    status: "malicious",
    confidence: 94.5,
    time: "May 22, 2026 09:54 AM",
    reason: "IP address and login page"
  },
  {
    id: 9,
    url: "https://bank-alert-verify.xyz",
    status: "malicious",
    confidence: 95.2,
    time: "May 22, 2026 09:45 AM",
    reason: "Bank and verify keywords"
  },
  {
    id: 10,
    url: "https://docs.python.org/3",
    status: "safe",
    confidence: 98.1,
    time: "May 22, 2026 09:40 AM",
    reason: "No high-risk lexical indicators"
  },
  {
    id: 11,
    url: "https://secure-login.company.example",
    status: "suspicious",
    confidence: 61.6,
    time: "May 22, 2026 09:35 AM",
    reason: "Multiple subdomains and login keyword"
  },
  {
    id: 12,
    url: "https://cloudflare.com",
    status: "safe",
    confidence: 97.6,
    time: "May 22, 2026 09:30 AM",
    reason: "Normal domain structure"
  }
];

export const trendData = [
  { day: "May 16", malicious: 420, safe: 1100 },
  { day: "May 17", malicious: 520, safe: 1350 },
  { day: "May 18", malicious: 490, safe: 1280 },
  { day: "May 19", malicious: 650, safe: 1520 },
  { day: "May 20", malicious: 580, safe: 1425 },
  { day: "May 21", malicious: 760, safe: 1680 },
  { day: "May 22", malicious: 690, safe: 1810 }
];
