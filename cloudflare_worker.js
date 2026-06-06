/**
 * CLOUDFLARE WORKER - Edge Security Layer
 * Defends against: DDoS, SQL injection, XSS, bot attacks, geo-restrictions
 * Runs at Cloudflare's edge (200+ cities worldwide)
 */

// OWASP Core Rule Set patterns
const SQLI_PATTERNS = [
  /(\%27)|(')|(\-\-)|(\%23)|(#)/i,
  /((\%3D)|(=))[^
]*((\%27)|(')|(\-\-)|(\%3B)|(;))/i,
  /\w*((\%27)|('))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i,
  /((\%27)|('))union/i,
  /exec(\s|\+)+(s|x)p\w+/i,
  /UNION\s+SELECT/i,
  /INSERT\s+INTO/i,
  /DELETE\s+FROM/i,
  /DROP\s+TABLE/i
];

const XSS_PATTERNS = [
  /<script[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
  /javascript:/gi,
  /on\w+\s*=/gi,
  /<iframe/gi,
  /<object/gi,
  /<embed/gi,
  /eval\(/gi,
  /expression\(/gi
];

const PATH_TRAVERSAL = [
  /\.\.\//g,
  /\.\.\/g,
  /%2e%2e%2f/gi,
  /%252e%252e%252f/gi
];

// Rate limiting store
const rateLimitStore = new Map();

async function checkRateLimit(clientIP, limit = 100, window = 60) {
  const key = `ratelimit:${clientIP}`;
  const now = Math.floor(Date.now() / 1000);

  let data = rateLimitStore.get(key) || { count: 0, reset: now + window };

  if (now > data.reset) {
    data = { count: 0, reset: now + window };
  }

  data.count++;
  rateLimitStore.set(key, data);

  return data.count <= limit;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const clientIP = request.headers.get('CF-Connecting-IP');
    const country = request.headers.get('CF-IPCountry');

    // LAYER 3-4: NETWORK/TRANSPORT DEFENSE

    // 1. Geo-blocking
    const BLOCKED_COUNTRIES = ['CN', 'RU', 'KP', 'IR'];
    if (BLOCKED_COUNTRIES.includes(country)) {
      return new Response('Access denied from your region', { 
        status: 403,
        headers: { 'Content-Type': 'text/plain' }
      });
    }

    // 2. IP reputation check
    const threatScore = request.cf?.threatScore || 0;
    if (threatScore > 50) {
      return new Response('Suspicious activity detected', { status: 403 });
    }

    // 3. Rate limiting
    if (!await checkRateLimit(clientIP, 100, 60)) {
      return new Response('Rate limit exceeded', { 
        status: 429,
        headers: {
          'Retry-After': '60',
          'X-RateLimit-Limit': '100',
          'X-RateLimit-Remaining': '0'
        }
      });
    }

    // LAYER 7: APPLICATION DEFENSE

    // 4. Request validation
    const userAgent = request.headers.get('User-Agent') || '';
    if (userAgent.length < 10 || userAgent.includes('curl') || userAgent.includes('wget')) {
      return new Response('Invalid client', { status: 403 });
    }

    // 5. Input sanitization
    const fullUrl = url.toString();
    for (const pattern of [...SQLI_PATTERNS, ...XSS_PATTERNS, ...PATH_TRAVERSAL]) {
      if (pattern.test(fullUrl)) {
        console.error(`[SECURITY] ${new Date().toISOString()} - IP: ${clientIP} - Type: blocked_request - Details: ${fullUrl}`);
        return new Response('Security violation detected', { 
          status: 403,
          headers: { 'X-Blocked-Reason': 'Malicious payload detected' }
        });
      }
    }

    // 6. Check body for POST requests
    if (request.method === 'POST') {
      const contentType = request.headers.get('Content-Type') || '';

      if (url.pathname.startsWith('/api/') && !contentType.includes('application/json')) {
        return new Response('Invalid content type', { status: 415 });
      }

      const clonedRequest = request.clone();
      const body = await clonedRequest.text();

      for (const pattern of SQLI_PATTERNS) {
        if (pattern.test(body)) {
          console.error(`[SECURITY] SQLi attempt from ${clientIP}: ${body.substring(0, 200)}`);
          return new Response('Security violation in request body', { status: 403 });
        }
      }

      if (body.length > 10 * 1024 * 1024) {
        return new Response('Request too large', { status: 413 });
      }
    }

    // 7. Security headers injection
    const response = await fetch(request);
    const newHeaders = new Headers(response.headers);

    newHeaders.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
    newHeaders.set('X-Content-Type-Options', 'nosniff');
    newHeaders.set('X-Frame-Options', 'DENY');
    newHeaders.set('X-XSS-Protection', '1; mode=block');
    newHeaders.set('Referrer-Policy', 'strict-origin-when-cross-origin');
    newHeaders.set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    newHeaders.set('Content-Security-Policy', 
      "default-src 'self'; " +
      "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; " +
      "style-src 'self' 'unsafe-inline'; " +
      "img-src 'self' data: https:; " +
      "connect-src 'self' https://api.eggbusiness.com; " +
      "frame-ancestors 'none'; " +
      "object-src 'none'; " +
      "base-uri 'self'; " +
      "form-action 'self';"
    );

    newHeaders.delete('Server');
    newHeaders.delete('X-Powered-By');

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: newHeaders
    });
  }
};
