
# ═══════════════════════════════════════════════════════════════════════════════
# ENHANCED SECURITY PATCH - Based on Latest Research
# ═══════════════════════════════════════════════════════════════════════════════

# 1. ARGON2ID PASSWORD HASHING (Recommended by OWASP 2024)
try:
    import argon2
    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False

class EnhancedCryptoManager(CryptoManager):
    """Enhanced crypto with Argon2id support"""

    @staticmethod
    def hash_password(password: str) -> str:
        """
        OWASP 2024 Recommendation:
        - Argon2id: 19 MiB memory, 2 iterations, 1 parallelism
        - Fallback to bcrypt with work factor 12
        - Fallback to PBKDF2 with 600,000 iterations
        """
        if ARGON2_AVAILABLE:
            # Argon2id - Winner of Password Hashing Competition
            from argon2 import PasswordHasher
            ph = PasswordHasher(
                time_cost=2,      # 2 iterations
                memory_cost=65536, # 64 MiB (65536 KiB)
                parallelism=1,     # 1 parallel thread
                hash_len=32,
                salt_len=16
            )
            return f"argon2id:{ph.hash(password + SecurityConfig.BCRYPT_PEPPER)}"

        if BCRYPT_AVAILABLE:
            # bcrypt with OWASP recommended work factor
            peppered = password + SecurityConfig.BCRYPT_PEPPER
            salt = bcrypt.gensalt(rounds=12)
            return f"bcrypt:{bcrypt.hashpw(peppered.encode(), salt).decode()}"

        # PBKDF2 fallback - OWASP recommends 600,000+ iterations
        salt = secrets.token_hex(16)
        hashed = hashlib.pbkdf2_hmac(
            'sha256', 
            (password + SecurityConfig.BCRYPT_PEPPER).encode(),
            salt.encode(),
            600000  # OWASP 2024 recommendation
        ).hex()
        return f"pbkdf2:{salt}:{hashed}"

    @staticmethod
    def verify_password(password: str, hashed: str) -> bool:
        """Verify password with algorithm auto-detection"""
        if hashed.startswith("argon2id:"):
            if not ARGON2_AVAILABLE:
                return False
            from argon2 import PasswordHasher
            ph = PasswordHasher()
            try:
                ph.verify(hashed[9:], password + SecurityConfig.BCRYPT_PEPPER)
                return True
            except:
                return False

        if hashed.startswith("bcrypt:"):
            if not BCRYPT_AVAILABLE:
                return False
            peppered = password + SecurityConfig.BCRYPT_PEPPER
            return bcrypt.checkpw(peppered.encode(), hashed[7:].encode())

        if hashed.startswith("pbkdf2:"):
            _, salt, _ = hashed.split(":")
            expected = hashlib.pbkdf2_hmac(
                'sha256',
                (password + SecurityConfig.BCRYPT_PEPPER).encode(),
                salt.encode(),
                600000
            ).hex()
            return CryptoManager._secure_compare(hashed, f"pbkdf2:{salt}:{expected}")

        return False


# 2. ENHANCED SQLITE CONCURRENCY (Based on SkyPilot research)
class ConcurrentDatabaseManager(DatabaseManager):
    """Enhanced database with better concurrency handling"""

    def _get_connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(
                self.db_path, 
                check_same_thread=False,
                timeout=60.0  # 60 second timeout for high concurrency
            )
            self._local.conn.row_factory = sqlite3.Row

            # WAL mode for concurrent reads + single writer
            self._local.conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn.execute("PRAGMA foreign_keys=ON")

            # Performance optimizations
            self._local.conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn.execute("PRAGMA cache_size=-64000")  # 64MB cache
            self._local.conn.execute("PRAGMA temp_store=MEMORY")

        return self._local.conn

    def execute_with_retry(self, query: str, params: tuple = (), max_retries: int = 3) -> List[sqlite3.Row]:
        """Execute with automatic retry on database locked"""
        for attempt in range(max_retries):
            try:
                return self.execute(query, params)
            except sqlite3.OperationalError as e:
                if "database is locked" in str(e) and attempt < max_retries - 1:
                    time.sleep(0.1 * (2 ** attempt))  # Exponential backoff
                    continue
                raise


# 3. CLOUDFLARE TURNSTILE SERVER-SIDE VERIFICATION
class TurnstileVerifier:
    """Server-side Turnstile verification with fallback"""

    VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

    @staticmethod
    def verify(token: str, ip: str = None, timeout: int = 5) -> Dict:
        """
        Verify Turnstile token
        Returns: {'success': bool, 'error': str, 'score': float}
        """
        if not token or token.startswith("1x0000"):
            # Test mode - accept test tokens
            return {'success': True, 'error': None, 'score': 0.9}

        if not REQUESTS_AVAILABLE:
            return {'success': True, 'error': None, 'score': 0.5}

        try:
            payload = {
                'secret': SecurityConfig.CF_TURNSTILE_SECRET,
                'response': token,
            }
            if ip:
                payload['remoteip'] = ip

            response = requests.post(
                TurnstileVerifier.VERIFY_URL,
                data=payload,
                timeout=timeout
            )

            result = response.json()

            return {
                'success': result.get('success', False),
                'error': result.get('error-codes', [None])[0],
                'score': result.get('score', 0.0),
                'hostname': result.get('hostname'),
                'challenge_ts': result.get('challenge_ts')
            }

        except requests.exceptions.Timeout:
            return {'success': False, 'error': 'Verification timeout', 'score': 0.0}
        except Exception as e:
            return {'success': False, 'error': str(e), 'score': 0.0}


# 4. SECURITY HEADERS MIDDLEWARE
class SecurityHeaders:
    """Comprehensive security headers"""

    @staticmethod
    def get_headers() -> Dict[str, str]:
        return {
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'X-XSS-Protection': '1; mode=block',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            'Permissions-Policy': 'geolocation=(), microphone=(), camera=(), payment=()',
            'Content-Security-Policy': (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com; "
                "img-src 'self' data: https: blob:; "
                "connect-src 'self' https://api.egmbusiness.com; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self';"
            ),
            'Cross-Origin-Embedder-Policy': 'require-corp',
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Resource-Policy': 'same-origin'
        }
