(function() {
// ==========================================
// 1. CONFIGURATION
// ==========================================

    const APP_VERSION = "2.2.7";
const RELEASE_NOTES = {
        "2.2.7": {
            title: "Release Notes",
            notes: [
                "🔑 Improved Skyplan token prompt with auto-quote cleaning & smooth background refresh",
                "📋 Updated ATIS and Clearance popups",
                "✍️ Journey log data downloaded directly from the server",
                "📁 Download OFPs directly from the server",
            ]
        }
    };
    const ENCRYPTION_KEY_NAME = 'efb_encryption_key';
    const ENCRYPTION_ALGO = {
        name: 'AES-GCM',
        length: 256
    };
    const AUTH_KEY = 'efb_auth_hash';
    const PERSIST_AUTH_KEY = 'efb_authenticated_persist';
    const MAX_ATTEMPTS = 5;
    const LOCKOUT_TIME = 15 * 60 * 1000; // 15 minutes
    const AUDIT_LOG_KEY = 'efb_audit_log';
    const MAX_LOG_ENTRIES = 1000;
    const EXPECTED_SW_HASH = '9576620d8aa0dc59965da7527c86f0d4616e76af27f345d134140d6a622af7cc';
    const SW_HASH_STORAGE_KEY = 'efb_sw_hash_cache';
    const PERSISTENT_INPUT_IDS = [
        'front-atis', 'front-atc', 'front-altm1', 'front-stby', 'front-altm2',
        'front-extra-kg', 'front-extra-reason', 'view-pic-block'
    ];

    const FLIGHT_THREAT_DICTIONARY = {
        notams: [
            { regex: /\b(?:AD|AERODROME|APPT)\s+(?:CLSD|CLOSED)\b/i, level: 'critical', type: 'ARPT CLSD' },
            { regex: /\bRWY\s+([0-9]{2}[LRC]?)\s+(?:CLSD|CLOSED)\b/i, level: 'critical', type: 'RWY CLSD' },
            { regex: /\b(?:ILS|LOC|GP|GLIDEPATH|VOR|NDB|DME|RNP|RNAV|GPS)\s+.*?(?:U\/S|UNSERVICEABLE|NOT AVBL|OUT OF SERVICE)\b/i, level: 'warning', type: 'NAVAID' },
            { regex: /\bTWY\s+([A-Z0-9]+(?:\s+AND\s+[A-Z0-9]+)*)\s+(?:CLSD|CLOSED)\b/i, level: 'warning', type: 'TWY CLSD' },
            { regex: /\bFCT\s+(?:U\/S|NOT AVBL)\b|\b(?:FIRE AND RESCUE|RFFS)\s+DOWNGRADED\b/i, level: 'critical', type: 'RFFS' },
            { regex: /\bBA\s+(?:POOR|1|2)\b|\b(?:ICE|SNOW|SLUSH)\s+ON\s+RWY\b/i, level: 'warning', type: 'BRAKING' },
            { regex: /\bBIRD\b/i, level: 'info', type: 'BIRDS' },
            { regex: /\b(?:WIP|WORK IN PROGRESS)\b/i, level: 'info', type: 'WIP' },
            { regex: /\b\d\/\d\/\d\b.*?(?:FROST|ICE|SNOW|SLUSH|WATER|POOR|COMPACTED|DRY|WET)/i, level: 'warning', type: 'RWY CC' },
            { regex: /\bRWY\s+CC\s+([0-3])\b/i, level: 'critical', type: 'RWY CC' },
            { regex: /\bRWY\s+CC\s+\d\/\d\/\d\b/i, level: 'info', type: 'RWY CC' },
            { regex: /\bRWY\s+COND(?:ITION)?\s+.*?(?:POOR|SLIPPERY|ICE|SNOW|SLUSH|WATER|STANDING)/i, level: 'warning', type: 'RWY CC' },
            { regex: /\bBRAKING ACTION\s+(?:POOR|MEDIUM POOR|NIL)\b/i, level: 'warning', type: 'BRAKING' },
            { regex: /\b(?:FIC|AIRMET|SIGMET)\b/i, level: 'warning', type: 'INFO' },
        ],
        weather: [
            { regex: /\b(?:TS|TSRA|VCTS|\+TSRA)\b/i, level: 'critical', type: 'THUNDERSTORM' },
            { regex: /\b(?:FZRA|FZDZ|\+SN|BLSN)\b/i, level: 'critical', type: 'FREEZING' },
            { regex: /\b(?:\+SN|BLSN)\b/i, level: 'critical', type: '+SNOW' },
            { regex: /\b(?:WS\s+RWY|WINDSHEAR)\b/i, level: 'critical', type: 'WINDSHEAR' },
            { regex: /\b(?:OVC|BKN|VV)00[0-2]\b/i, level: 'critical', type: 'CEILING' },
            { regex: /\b(?:OVC|BKN|VV)00[3-6]\b/i, level: 'warning', type: 'CEILING' },
            { regex: /\bR[0-9]{2}[LRC]?\/0[0-5][0-9]{2}/i, level: 'critical', type: 'RVR' }
        ]
    };

    const JOURNEY_CONFIG = {
        fontSize: 8,
        rowGap: 17, 
        headers: {}
    };

    const TIME_X = 485, ATO_X = 485, FOB_X = 445, NOTES_X = 160;
    const V_LIFT = 2;       
    const LINE_HEIGHT = 12;
    const SAVE_STATE_DEBOUNCE = 1000;
    const pads = {
        main: { canvasId: 'sig-canvas', pad: null, lastWidth: 0, lastHeight: 0, lastRatio: 1 },
        atis: { canvasId: 'front-atis-canvas', pad: null, lastWidth: 0, lastHeight: 0, lastRatio: 1 },
        atc:  { canvasId: 'front-atc-canvas', pad: null, lastWidth: 0, lastHeight: 0, lastRatio: 1 }
    };
    let ofpCache = null; let cacheTime = 0; const CACHE_TTL = 5000;
    let waypointATOCache = [];   // array of input elements for o-a-*
    let alternateATOCache = [];  // array for a-a-*
    let isActivating = false;
    let isReordering = false;
    let signaturePad = null;
    let savedSignatureData = null;
    let takeoffFuelInput = null;
    let waypointFuelCache = [];
    let pdfFallbackElement = null;
    let isOFPLoaded = false;
    let journeyLogTemplateBytes = null;
    let waypoints = [], alternateWaypoints = [], dailyLegs = [];
    let fuelData = [];
    let crewData = [];
    let blockFuelValue = 0;
    let dutyStartTime = null;
    let autoLockTimer = null;
    let currentAtisInputMode = 'typing';
    let waypointTableCache = {
        waypoints: [],
        alternateWaypoints: [],
        lastUpdate: 0
    };
    let frontCoords = {  
        atis: null, atcLabel: null, altm1: null, stby: null, altm2: null, picBlockLabel: null, reasonLabel: null 
    };
    let dbPromise = null;
    let depAlertsByAirport = {};
    let destAlertsByAirport = {};
    let altnAlertsByAirport = {};

// ==========================================
// 2. UTILITY SECURITY AND UPDATE
// ==========================================

    // Show release notes for the current version
    function showReleaseNotes() {
        const releaseData = RELEASE_NOTES[APP_VERSION] || {
            title: `Version ${APP_VERSION}`,
            notes: ["No release notes available."]
        };
        createModal({
            title: releaseData.title,
            showVersion: APP_VERSION,
            listItems: releaseData.notes,
            confirmText: 'Close',
            icon: '📋',
            type: 'info'
        });
    }

    function verifyUpdateOrigin(registration) {
        // During initial installation, registration.active might be null
        const scriptURL = registration.active ? registration.active.scriptURL : registration.scope || '';
        
        // If no scriptURL (first install), allow it
        if (!scriptURL) {
            console.log('No active service worker - allowing first install');
            return true;
        }
        
        // Only allow updates from same origin
        try {
            const url = new URL(scriptURL);
            if (url.origin !== window.location.origin) {
                console.error('Service worker from different origin:', url.origin, 'expected:', window.location.origin);
                return false;
            }
            return true;
        } catch (error) {
            console.error('Error parsing service worker URL:', error);
            return false; // Better safe than sorry
        }
    }

    // Audit logging function
    async function logSecurityEvent(eventType, details = {}) {
        try {
            const logEntry = {
                timestamp: new Date().toISOString(),
                event: eventType,
                details: details,
                userAgent: navigator.userAgent,
                version: APP_VERSION
            };
            
            // Get existing log
            const encryptedLog = localStorage.getItem(AUDIT_LOG_KEY);
            let log = [];
            
            if (encryptedLog) {
                try {
                    log = await decryptData(encryptedLog);
                    // Ensure log is an array (fallback might return non‑array)
                    if (!Array.isArray(log)) {
                        console.warn('Audit log is not an array, resetting');
                        log = [];
                    }
                } catch {
                    // Start fresh if decryption fails
                    log = [];
                }
            }
            
            // Add new entry
            log.push(logEntry);
            
            // Keep only recent entries
            if (log.length > MAX_LOG_ENTRIES) {
                log = log.slice(-MAX_LOG_ENTRIES);
            }
            
            // Encrypt and save
            const encrypted = await encryptData(log);
            localStorage.setItem(AUDIT_LOG_KEY, encrypted);
            
        } catch (error) {
            console.error('Failed to log security event:', error);
        }
    }

    window.viewAuditLog = async function() {
            try {
                const encryptedLog = localStorage.getItem(AUDIT_LOG_KEY);
                if (!encryptedLog) {
                    alert('No audit logs found');
                    return;
                }
                
                const log = await decryptData(encryptedLog);
                const logText = log.map(entry => 
                    `${entry.timestamp} - ${entry.event}\n${JSON.stringify(entry.details, null, 2)}`
                ).join('\n\n---\n\n');
                
                const win = window.open('', '_blank');
                if (!win) {
                    alert('Pop-up blocked. Please allow pop-ups');
                    return;
                }

                win.document.title = "Audit Log Viewer";
                const pre = win.document.createElement('pre');
                pre.textContent = logText;
                pre.style.padding = "20px";
                pre.style.fontFamily = "monospace";
                pre.style.whiteSpace = "pre-wrap"; 

                win.document.body.appendChild(pre);
                
            } catch (error) {
                console.error('Failed to view audit log:', error);
                alert('Error accessing audit log');
            }
        };

    async function setupAuthentication() {
        // Check if already authenticated in this session
        if (sessionStorage.getItem('efb_authenticated') === 'true') {
            return true;
        }

        // Check if persistent authentication is enabled (auto-lock = Never)
        const settings = JSON.parse(localStorage.getItem('efb_settings') || '{}');
        const autoLockSetting = settings.autoLockTime;

        // Use == to accept both string '0' and number 0
        if (autoLockSetting == 0 && localStorage.getItem(PERSIST_AUTH_KEY) === 'true') {
            // Restore authenticated session silently
            sessionStorage.setItem('efb_authenticated', 'true');
            resetAutoLockTimer();
            setupActivityTracking();
            console.log('Persistent authentication restored');
            return true;
        }
        
        // Check lockout status
        const lockoutUntil = parseInt(localStorage.getItem('efb_lockout_until') || '0');
        if (Date.now() < lockoutUntil) {
            const minutes = Math.ceil((lockoutUntil - Date.now()) / 60000);
            alert(`Account locked. Try again in ${minutes} minutes.`);
            return false;
        }
        
        // Get stored hash
        const storedHash = localStorage.getItem(AUTH_KEY);
        const failedAttempts = parseInt(localStorage.getItem('efb_failed_attempts') || '0');
        
        // If no PIN is set, prompt to create one
        if (!storedHash) {
            return await setupNewPIN();
        }
        
        // Show authentication dialog
        return new Promise((resolve) => {
            const dialog = document.createElement('div');
            dialog.style.cssText = `
                position: fixed;
                top: 0;
                left: 0;
                right: 0;
                bottom: 0;
                background: rgba(0,0,0,0.9);
                display: flex;
                justify-content: center;
                align-items: center;
                z-index: 99999;
                backdrop-filter: blur(10px);
            `;
            
            dialog.innerHTML = `
                <div style="
                    background: var(--panel);
                    border-radius: 15px;
                    padding: 30px;
                    max-width: 400px;
                    width: 90%;
                    border: 2px solid var(--accent);
                    box-shadow: 0 20px 60px rgba(0,0,0,0.5);
                    text-align: center;
                ">
                    <h2 style="color: var(--accent); margin-top: 0; margin-bottom: 10px;">
                        🔐 EFB Log Pro
                    </h2>
                    <p style="color: var(--dim); margin-bottom: 25px;">
                        Enter PIN to continue
                    </p>
                    
                    <input type="password" 
                        id="auth-pin-input" 
                        maxlength="6" 
                        inputmode="numeric"
                        pattern="[0-9]*"
                        style="
                            width: 200px;
                            padding: 15px;
                            font-size: 24px;
                            text-align: center;
                            letter-spacing: 8px;
                            border: 2px solid var(--border);
                            border-radius: 10px;
                            background: var(--input);
                            color: var(--text);
                            margin-bottom: 20px;
                        "
                        placeholder="••••••">
                    
                    <div id="auth-error" style="color: var(--error); min-height: 20px; margin-bottom: 20px;"></div>
                    
                    <div style="display: flex; gap: 15px;">
                        <button id="auth-cancel" style="
                            flex: 1;
                            padding: 12px;
                            background: transparent;
                            border: 1px solid var(--border);
                            color: var(--text);
                            border-radius: 10px;
                            cursor: pointer;
                        ">Cancel</button>
                        
                        <button id="auth-submit" style="
                            flex: 1;
                            padding: 12px;
                            background: var(--accent);
                            border: none;
                            color: white;
                            border-radius: 10px;
                            font-weight: bold;
                            cursor: pointer;
                        ">Unlock</button>
                    </div>
                    
                    <p style="color: var(--dim); font-size: 12px; margin-top: 20px;">
                        ${failedAttempts > 0 ? `${failedAttempts} failed attempts` : ''}
                    </p>
                </div>
            `;
            
            document.body.appendChild(dialog);
            const pinInput = document.getElementById('auth-pin-input');
            pinInput.focus();
            
            // Handle PIN entry
            pinInput.addEventListener('input', (e) => {
                // Auto-submit on 6 digits
                if (e.target.value.length === 6) {
                    document.getElementById('auth-submit').click();
                }
            });
            
            // Submit handler
            document.getElementById('auth-submit').onclick = async () => {
                const pin = pinInput.value;
                const errorDiv = document.getElementById('auth-error');
                
                if (!pin || pin.length !== 6) {
                    errorDiv.textContent = 'PIN must be 6 digits';
                    return;
                }
                
                // Simple hash function (in production)
                const hash = await simpleHash(pin);
                
                if (hash === storedHash) {
                    // Successful login
                    localStorage.setItem('efb_failed_attempts', '0');
                    sessionStorage.setItem('efb_authenticated', 'true');
                    // If auto-lock is set to Never, persist authentication across reloads
                    const settings = JSON.parse(localStorage.getItem('efb_settings') || '{}');
                    if (settings.autoLockTime == 0) { 
                        localStorage.setItem(PERSIST_AUTH_KEY, 'true');
                    }
                    resetAutoLockTimer();
                    setupActivityTracking();
                    // Log successful authentication
                    try {
                        await logSecurityEvent('AUTH_SUCCESS', {
                            method: 'pin',
                            timestamp: new Date().toISOString()
                        });
                    } catch (logError) {
                        console.error('Failed to log auth success:', logError);
                    }
                    
                    document.body.removeChild(dialog);
                    resolve(true);
                } else {
                    // Failed attempt
                    const newAttempts = failedAttempts + 1;
                    localStorage.setItem('efb_failed_attempts', newAttempts.toString());
                    
                    // Log failed authentication
                    try {
                        await logSecurityEvent('AUTH_FAILED', {
                            attempts: newAttempts,
                            locked: newAttempts >= MAX_ATTEMPTS,
                            timestamp: new Date().toISOString()
                        });
                    } catch (logError) {
                        console.error('Failed to log auth failure:', logError);
                    }
                    
                    if (newAttempts >= MAX_ATTEMPTS) {
                        // Lockout
                        const lockoutUntil = Date.now() + LOCKOUT_TIME;
                        localStorage.setItem('efb_lockout_until', lockoutUntil.toString());
                        errorDiv.textContent = `Too many attempts. Locked for 15 minutes.`;
                        
                        setTimeout(() => {
                            document.body.removeChild(dialog);
                            resolve(false);
                        }, 3000);
                    } else {
                        errorDiv.textContent = `Invalid PIN. ${MAX_ATTEMPTS - newAttempts} attempts remaining.`;
                        pinInput.value = '';
                        pinInput.focus();
                    }
                }
            };
            
            // Cancel handler
            document.getElementById('auth-cancel').onclick = () => {
                document.body.removeChild(dialog);
                resolve(false);
            };
        });
    }

    function autoLockApp() {
        // Clear authentication
        sessionStorage.removeItem('efb_authenticated');
        localStorage.removeItem(PERSIST_AUTH_KEY);
        
        // Clear timer
        if (autoLockTimer) {
            clearTimeout(autoLockTimer);
            autoLockTimer = null;
        }
        
        // Show auth dialog
        setupAuthentication().then(authenticated => {
            if (authenticated) {
                // User re-authenticated successfully
                resetAutoLockTimer();
            }
        });
    }

    function resetAutoLockTimer() {
        // Clear existing timer
        if (autoLockTimer) {
            clearTimeout(autoLockTimer);
            autoLockTimer = null;
        }
        
        // Get settings
        const settings = JSON.parse(localStorage.getItem('efb_settings') || '{}');
        let setting = parseInt(settings.autoLockTime);
        const autoLockMinutes = isNaN(setting) ? 15 : setting;
        
        // Only set timer if auto-lock is enabled (not 0)
        if (autoLockMinutes > 0) {
            const lockTimeMs = autoLockMinutes * 60 * 1000;
            
            autoLockTimer = setTimeout(() => {
                if (sessionStorage.getItem('efb_authenticated') === 'true') {
                    console.log('Auto-locking due to inactivity');
                    autoLockApp();
                }
            }, lockTimeMs);
        }
    }

    function setupActivityTracking() {
        const activityEvents = ['mousedown', 'mousemove', 'keydown', 'scroll', 'touchstart', 'click'];
        
        activityEvents.forEach(eventName => {
            document.addEventListener(eventName, resetAutoLockTimer, { passive: true });
        });
    }

    // Simple hash function
    async function simpleHash(pin) {
        const encoder = new TextEncoder();
        const data = encoder.encode(pin + 'efb_salt'); // Add salt
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').substring(0, 32);
    }

    // Setup new PIN
    async function setupNewPIN() {
        return new Promise((resolve) => {
            const dialog = document.createElement('div');
            dialog.style.cssText = `
                position: fixed;
                top: 0;
                left: 0;
                right: 0;
                bottom: 0;
                background: rgba(0,0,0,0.9);
                display: flex;
                justify-content: center;
                align-items: center;
                z-index: 99999;
            `;
            
            dialog.innerHTML = `
                <div style="
                    background: var(--panel);
                    border-radius: 15px;
                    padding: 30px;
                    max-width: 400px;
                    width: 90%;
                    text-align: center;
                ">
                    <h2 style="color: var(--accent); margin-top: 0;">
                        🔐 Set PIN
                    </h2>
                    <p style="color: var(--dim); margin-bottom: 20px;">
                        Create a 6-digit PIN to secure your flight data
                    </p>
                    
                    <input type="password" 
                        id="new-pin-input" 
                        maxlength="6" 
                        inputmode="numeric"
                        placeholder="Enter 6-digit PIN"
                        style="width: 200px; padding: 12px; margin-bottom: 15px; text-align: center;">
                    
                    <input type="password" 
                        id="confirm-pin-input" 
                        maxlength="6" 
                        inputmode="numeric"
                        placeholder="Confirm PIN"
                        style="width: 200px; padding: 12px; margin-bottom: 20px; text-align: center;">
                    
                    <div id="pin-error" style="color: var(--error); min-height: 20px; margin-bottom: 20px;"></div>
                    
                    <button id="set-pin-btn" style="
                        padding: 12px 30px;
                        background: var(--accent);
                        border: none;
                        color: white;
                        border-radius: 10px;
                        font-weight: bold;
                        cursor: pointer;
                    ">Set PIN</button>
                </div>
            `;
            
            document.body.appendChild(dialog);
            
            document.getElementById('set-pin-btn').onclick = async () => {
                const pin1 = document.getElementById('new-pin-input').value;
                const pin2 = document.getElementById('confirm-pin-input').value;
                const errorDiv = document.getElementById('pin-error');
                
                if (pin1.length !== 6 || pin2.length !== 6) {
                    errorDiv.textContent = 'PIN must be 6 digits';
                    return;
                }
                
                if (pin1 !== pin2) {
                    errorDiv.textContent = 'PINs do not match';
                    return;
                }
                
                if (/^(\d)\1{5}$/.test(pin1)) { // Simple pattern check
                    errorDiv.textContent = 'Avoid simple patterns (like 111111)';
                    return;
                }
                
                // Save hash
                const hash = await simpleHash(pin1);
                localStorage.setItem(AUTH_KEY, hash);
                sessionStorage.setItem('efb_authenticated', 'true');
                
                // Log PIN setup
                try {
                    await logSecurityEvent('AUTH_SETUP', {
                        method: 'pin_setup',
                        timestamp: new Date().toISOString()
                    });
                } catch (logError) {
                    console.error('Failed to log auth setup:', logError);
                }
                
                document.body.removeChild(dialog);
                resolve(true);
            };
        });
    }

    async function changePIN() {
        return new Promise((resolve) => {
            const dialog = document.createElement('div');
            dialog.className = 'settings-modal';
            
            dialog.innerHTML = `
                <div class="settings-modal-content">
                    <h3>🔒 Change PIN</h3>
                    <p style="color: var(--dim); margin-bottom: 20px;">
                        Enter your current PIN, then create a new 6-digit PIN.
                    </p>
                    
                    <div style="margin-bottom: 15px;">
                        <label style="display: block; margin-bottom: 5px; color: var(--text); font-size: 14px;">
                            Current PIN
                        </label>
                        <input type="password" id="current-pin" maxlength="6" inputmode="numeric"
                            style="width: 100%; padding: 12px; border-radius: 8px; border: 1px solid var(--border);
                                background: var(--input); color: var(--text); text-align: center; letter-spacing: 8px;"
                            placeholder="••••••">
                    </div>
                    
                    <div style="margin-bottom: 15px;">
                        <label style="display: block; margin-bottom: 5px; color: var(--text); font-size: 14px;">
                            New PIN
                        </label>
                        <input type="password" id="new-pin" maxlength="6" inputmode="numeric"
                            style="width: 100%; padding: 12px; border-radius: 8px; border: 1px solid var(--border);
                                background: var(--input); color: var(--text); text-align: center; letter-spacing: 8px;"
                            placeholder="••••••">
                    </div>
                    
                    <div style="margin-bottom: 20px;">
                        <label style="display: block; margin-bottom: 5px; color: var(--text); font-size: 14px;">
                            Confirm New PIN
                        </label>
                        <input type="password" id="confirm-pin" maxlength="6" inputmode="numeric"
                            style="width: 100%; padding: 12px; border-radius: 8px; border: 1px solid var(--border);
                                background: var(--input); color: var(--text); text-align: center; letter-spacing: 8px;"
                            placeholder="••••••">
                    </div>
                    
                    <div id="pin-error" style="color: var(--error); min-height: 20px; margin-bottom: 20px;"></div>
                    
                    <div class="settings-modal-actions">
                        <button class="btn-cancel" id="pin-cancel-btn">Cancel</button>
                        <button class="btn-confirm" id="pin-submit-btn">Change PIN</button>
                    </div>
                </div>
            `;
            
            document.body.appendChild(dialog);
            
            // Add event listeners for modal buttons
            document.getElementById('pin-cancel-btn').addEventListener('click', () => {
                dialog.remove();
                resolve(false);
            });
            
            document.getElementById('pin-submit-btn').addEventListener('click', async () => {
                await submitPINChange(dialog);
            });
            
            document.getElementById('current-pin').focus();
        });
    }

    async function submitPINChange(dialog) {
        const currentPIN = document.getElementById('current-pin').value;
        const newPIN = document.getElementById('new-pin').value;
        const confirmPIN = document.getElementById('confirm-pin').value;
        const errorDiv = document.getElementById('pin-error');
        
        // Validate inputs
        if (!currentPIN || !newPIN || !confirmPIN) {
            errorDiv.textContent = 'All fields are required';
            return;
        }
        
        if (newPIN.length !== 6 || confirmPIN.length !== 6) {
            errorDiv.textContent = 'PIN must be 6 digits';
            return;
        }
        
        if (newPIN !== confirmPIN) {
            errorDiv.textContent = 'New PINs do not match';
            return;
        }
        
        if (/^(\d)\1{5}$/.test(newPIN)) {
            errorDiv.textContent = 'Avoid simple patterns (like 111111)';
            return;
        }
        
        // Verify current PIN
        const storedHash = localStorage.getItem(AUTH_KEY);
        const currentHash = await simpleHash(currentPIN);
        
        if (currentHash !== storedHash) {
            errorDiv.textContent = 'Current PIN is incorrect';
            return;
        }
        
        // Save new PIN
        const newHash = await simpleHash(newPIN);
        localStorage.setItem(AUTH_KEY, newHash);
        
        // Log security event
        await logSecurityEvent('PIN_CHANGED', {
            timestamp: new Date().toISOString()
        });
        
        // Close dialog and show success
        dialog.remove();
        showToast('PIN changed successfully');
    }

    async function getEncryptionKey() {
        // Try to get existing key from storage
        const storedKey = localStorage.getItem(ENCRYPTION_KEY_NAME);
        
        if (storedKey) {
            // Import existing key
            const keyBuffer = Uint8Array.from(atob(storedKey), c => c.charCodeAt(0));
            return await crypto.subtle.importKey(
                'raw',
                keyBuffer,
                ENCRYPTION_ALGO,
                false,
                ['encrypt', 'decrypt']
            );
        } else {
            // Generate new key
            const key = await crypto.subtle.generateKey(
                ENCRYPTION_ALGO,
                true,
                ['encrypt', 'decrypt']
            );
            
            // Export and store
            const exported = await crypto.subtle.exportKey('raw', key);
            const keyStr = btoa(String.fromCharCode(...new Uint8Array(exported)));
            localStorage.setItem(ENCRYPTION_KEY_NAME, keyStr);
            
            return key;
        }
    }

    async function encryptData(data) {
        try {
            const key = await getEncryptionKey();
            const iv = crypto.getRandomValues(new Uint8Array(12)); // 12 bytes for GCM

            // Safely stringify the data – catch circular references
            let jsonString;
            try {
                jsonString = JSON.stringify(data);
            } catch (stringifyError) {
                console.error('encryptData: JSON.stringify failed:', stringifyError);
                // Return a minimal fallback that will not cause another error
                return btoa(JSON.stringify({
                    encrypted: false,
                    error: 'Data too complex to stringify',
                    timestamp: new Date().toISOString()
                }));
            }

            const encoded = new TextEncoder().encode(jsonString);
            const encrypted = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv },
                key,
                encoded
            );

            // Combine IV + encrypted data
            const result = new Uint8Array(iv.length + encrypted.byteLength);
            result.set(iv, 0);
            result.set(new Uint8Array(encrypted), iv.length);

            return btoa(String.fromCharCode(...result));
        } catch (error) {
            console.error('Encryption failed:', error);
            // Ultimate fallback – store only a placeholder
            return btoa(JSON.stringify({
                encrypted: false,
                error: 'Encryption failed',
                timestamp: new Date().toISOString()
            }));
        }
    }

    async function decryptData(encryptedBase64) {
        try {
            // Check if it's unencrypted fallback
            const decoded = JSON.parse(atob(encryptedBase64));
            if (decoded.encrypted === false) {
                console.warn('Using unencrypted fallback data');
                return decoded.data;
            }
        } catch {
            // Proceed with decryption
        }
        
        try {
            const key = await getEncryptionKey();
            const encryptedData = Uint8Array.from(atob(encryptedBase64), c => c.charCodeAt(0));
            
            // Extract IV (first 12 bytes) and ciphertext
            const iv = encryptedData.slice(0, 12);
            const ciphertext = encryptedData.slice(12);
            
            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv },
                key,
                ciphertext
            );
            
            return JSON.parse(new TextDecoder().decode(decrypted));
        } catch (error) {
            console.error('Decryption failed:', error);
            throw new Error('Failed to decrypt data. It may be corrupted or from a different device.');
        }
    }

    // Service worker
    if ('serviceWorker' in navigator && (window.location.protocol === 'https:' || window.location.protocol === 'http:')) {
    
    // Only register if HTTPS (or localhost for development)
    const isSecure = window.location.protocol === 'https:' || 
                    window.location.hostname === 'localhost' ||
                    window.location.hostname === '127.0.0.1';
    
    if (!isSecure) {
        console.warn('Service worker registration skipped: not HTTPS');
        return;
    }
    
    // Add a pre-verification check before registering
    async function preVerifyServiceWorker() {
        try {
            let response;
            
            // Try to fetch from network first
            try {
                response = await fetch('sw.js', {
                    cache: 'no-store',
                    headers: {
                        'Cache-Control': 'no-cache'
                    }
                });
                
                if (!response.ok) throw new Error('Failed to fetch service worker');
            } catch (networkError) {
                console.log('Network fetch failed, device may be offline:', networkError);
                
                // Check if we have a cached hash for offline verification
                const cachedHashData = localStorage.getItem(SW_HASH_STORAGE_KEY);
                if (cachedHashData) {
                    try {
                        const { hash, timestamp, version } = JSON.parse(cachedHashData);
                        
                        // Check if cache is not too old (e.g., less than 30 days)
                        const cacheAge = Date.now() - timestamp;
                        const MAX_CACHE_AGE = 30 * 24 * 60 * 60 * 1000; // 30 days
                        
                        if (cacheAge < MAX_CACHE_AGE && hash === EXPECTED_SW_HASH) {
                            console.log('Using cached service worker hash for offline verification');
                            return true; // Accept cached verification
                        } else {
                            console.log('Cached hash is expired or invalid');
                        }
                    } catch (e) {
                        console.log('Failed to parse cached hash:', e);
                    }
                }
                
                // If we get here, we can't verify
                const shouldContinue = confirm(
                    'Cannot verify service worker while offline.\n\n' +
                    'Continue without service worker verification?\n\n' +
                    'Note: Some offline features may not work properly.'
                );
                
                if (shouldContinue) {
                    return false; // Don't register service worker
                }
                throw new Error('Service worker verification failed: Device is offline');
            }
            
            // We have a response, calculate hash
            const swText = await response.text();
            const encoder = new TextEncoder();
            const data = encoder.encode(swText);
            const hashBuffer = await crypto.subtle.digest('SHA-256', data);
            const hashArray = Array.from(new Uint8Array(hashBuffer));
            const calculatedHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
            
            // Cache the hash for future offline use
            try {
                localStorage.setItem(SW_HASH_STORAGE_KEY, JSON.stringify({
                    hash: calculatedHash,
                    timestamp: Date.now(),
                    version: APP_VERSION
                }));
            } catch (e) {
                console.log('Failed to cache service worker hash:', e);
            }
            
            if (calculatedHash !== EXPECTED_SW_HASH) {
                console.error('Service worker integrity check failed');
                throw new Error('Service worker has been modified');
            }
            
            return true;
        } catch (error) {
            console.error('Service worker verification failed:', error);
            
            // Ask user if they want to continue without verification
            const shouldContinue = confirm(`Service worker verification failed: ${error.message}\n\nContinue without service worker?`);
            if (shouldContinue) {
                return false; // Don't register service worker
            }
            throw error;
        }
    }
    
    // Pre-verify before registering
    preVerifyServiceWorker().then(shouldRegister => {
        if (!shouldRegister) {
            console.log('Service worker registration skipped due to verification failure');
            return;
        }
        
        navigator.serviceWorker.register('sw.js')
        .then(reg => {
            
            // Verify origin first
            if (!verifyUpdateOrigin(reg)) {
                console.error('Service worker origin verification failed');
                reg.unregister();
                return;
            }
            
            // 1. Check on Load
            reg.update();

            // 2. AUTO-CHECK: Check for updates every 15 minutes
            setInterval(() => {
                console.log("Checking for app updates...");
                
                // Verify before updating
                if (verifyUpdateOrigin(reg)) {
                    reg.update();
                } else {
                    console.error('Skipping update: origin verification failed');
                }
            }, 15 * 60 * 1000);

            // 3. Listen for a new worker
            reg.onupdatefound = () => {
                const installingWorker = reg.installing;
                installingWorker.onstatechange = async () => {
                    if (installingWorker.state === 'installed' && navigator.serviceWorker.controller) {
                        console.log('New service worker installed and waiting');
                        try {
                            // Fetch the new service worker script
                            const response = await fetch(installingWorker.scriptURL, { cache: 'no-store' });
                            const swText = await response.text();
                            
                            // Hash Verification
                            const encoder = new TextEncoder();
                            const data = encoder.encode(swText);
                            const hashBuffer = await crypto.subtle.digest('SHA-256', data);
                            const hashArray = Array.from(new Uint8Array(hashBuffer));
                            const calculatedHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
                            
                            const hashValid = (calculatedHash === EXPECTED_SW_HASH);
                            
                            if (!hashValid) {
                                console.error('New service worker failed hash check:', { calculatedHash, expected: EXPECTED_SW_HASH });
                                installingWorker.postMessage({ type: 'UNINSTALL' });
                                alert('Update verification failed. Update rejected.');
                                
                                if (typeof logSecurityEvent === 'function') {
                                    await logSecurityEvent('SERVICE_WORKER_HASH_MISMATCH', {
                                        calculatedHash,
                                        expectedHash: EXPECTED_SW_HASH,
                                        scriptURL: installingWorker.scriptURL
                                    });
                                }
                                return;
                            }
                            
                            // EXTRACT VERSION from sw.js
                            const versionMatch = swText.match(/SW_VERSION\s*=\s*['"]([^'"]+)['"]/);
                            const newVersion = versionMatch ? versionMatch[1] : '0.0';
                            console.log('📦 New version extracted:', newVersion);
                            console.log('📦 Current app version:', APP_VERSION);
                            
                            // COMPARE with current app version
                            if (isNewerVersion(newVersion, APP_VERSION)) {
                                // Get release notes (fallback to generic)
                                const releaseData = RELEASE_NOTES[newVersion] || {
                                    title: "New Version Available",
                                    notes: ["Improvements and bug fixes"]
                                };
                                console.log('🎯 Showing update modal for version', newVersion);
                                showUpdateModal(newVersion, releaseData, () => {
                                    installingWorker.postMessage({ type: 'SKIP_WAITING' });
                                    setTimeout(() => window.location.reload(), 500);
                                });
                            }
                            // else: silently ignore – already up to date
                            
                        } catch(err) {
                            console.error('Failed to verify/parse update:', err);
                        }
                    }
                };
            };
        })
        .catch(err => {
            console.error('Service worker registration failed:', err);
            // Log the error
            if (typeof logSecurityEvent === 'function') {
                logSecurityEvent('SERVICE_WORKER_REGISTRATION_FAILED', {
                    error: err.message,
                    protocol: window.location.protocol
                });
            }
        });

        navigator.serviceWorker.addEventListener('controllerchange', () => {
            window.location.reload();
        });
        }).catch(err => {
            console.error('Service worker pre-verification failed, not registering:', err);
        });
    }

// ==========================================
// 3. INITIALIZATION
// ==========================================
    // Fast ID selector
    const el = (id) => document.getElementById(id);

    // Fast, reflow-free text setter
    function safeText(id, val) { 
        const e = el(id); 
        // Use textContent instead of innerText to prevent expensive CSS layout recalculations
        if (e) e.textContent = val || ''; 
    }

    // Smart input/text setter
    function safeSet(id, val) { 
        const e = el(id); 
        if (!e) return;
        
        if (e.tagName === 'INPUT' || e.tagName === 'SELECT' || e.tagName === 'TEXTAREA') {
            e.value = val || '';
        } else {
            e.textContent = val || ''; 
        }
    }

    // High-speed string sanitization (avoids DOM creation and memory leaks)
    function sanitizeHTML(str) {
        if (!str) return '';
        const escapeMap = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;'
        };
        return String(str).replace(/[&<>"']/g, match => escapeMap[match]);
    }

    // Standard high-performance debounce
    function debounce(func, wait, immediate = false) {
        let timeout;
        const debounced = function(...args) {
            const context = this;
            const later = () => {
                timeout = null;
                if (!immediate) func.apply(context, args);
            };
            const callNow = immediate && !timeout;
            clearTimeout(timeout);
            timeout = setTimeout(later, wait);
            if (callNow) func.apply(context, args);
        };
        debounced.cancel = () => {
            clearTimeout(timeout);
            timeout = null;
        };
        return debounced;
    }

    window.onload = async function() {
        const authenticated = await setupAuthentication();
        
        if (!authenticated) {
            document.body.innerHTML = `
                <div style="display:flex; justify-content:center; align-items:center; height:100vh; background:var(--background); color:var(--text); text-align:center; padding:20px;">
                    <div>
                        <h1>🔒 Access Denied</h1>
                        <p>Authentication required to use EFB Log Pro</p>
                        <button onclick="location.reload()" style="margin-top:20px; padding:10px 20px; background:var(--accent); color:white; border:none; border-radius:5px; cursor:pointer;">Try Again</button>
                    </div>
                </div>`;
            return;
        }

        const bootSequence = async () => {
            await initializeApp();
            setTimeout(initializeSettings, 2000);
        };

        if ('requestIdleCallback' in window) {
            requestIdleCallback(bootSequence);
        } else {
            setTimeout(bootSequence, 1000);
        }
    };

    window.clearAtisCanvas = () => typeof clearPad === 'function' && clearPad('atis');
    window.clearAtcCanvas = () => typeof clearPad === 'function' && clearPad('atc');
    window.clearSignature = () => typeof clearPad === 'function' && clearPad('main');

    // One-time migration of legacy localStorage state (Parallelized)
    async function migrateLegacyState() {
        const MIGRATION_KEY = 'efb_state_migration_v2';
        if (localStorage.getItem(MIGRATION_KEY) === 'done') return;

        const storages = [
            { key: 'efb_log_state', encrypted: true },
            { key: 'efb_log_state_fallback', encrypted: false },
            { key: 'efb_log_state_plain', encrypted: false }
        ];

        // Process all storage migrations concurrently for speed
        await Promise.all(storages.map(async ({ key, encrypted }) => {
            const raw = localStorage.getItem(key);
            if (!raw) return;

            try {
                let state;
                if (encrypted) {
                    state = await decryptData(raw).catch(() => null);
                } else {
                    state = JSON.parse(raw);
                }
                
                if (!state) return;

                if (state.routeStructure !== undefined || state.waypointUserValues !== undefined) {
                    delete state.routeStructure;
                    delete state.waypointUserValues;
                    
                    const toSave = encrypted ? await encryptData(state) : JSON.stringify(state);
                    localStorage.setItem(key, toSave);
                }
            } catch (e) {
                console.warn(`Failed to migrate ${key}:`, e);
            }
        }));

        localStorage.setItem(MIGRATION_KEY, 'done');
    }

    // High-speed Database cleanup utility
    async function cleanupOrphanedOrders() {
        try {
            const db = await getDB();
            if (!db.objectStoreNames.contains('ofp_orders') || !db.objectStoreNames.contains('ofps')) return;
            
            const tx = db.transaction(["ofps", "ofp_orders"], "readwrite");
            const ofpsStore = tx.objectStore("ofps");
            const ordersStore = tx.objectStore("ofp_orders");
            
            // Get ALL valid IDs instantly (No heavy PDF data fetching)
            const validIds = new Set(await new Promise(res => {
                const req = ofpsStore.getAllKeys();
                req.onsuccess = () => res(req.result);
            }));

            // Get all orders
            const orders = await new Promise(res => {
                const req = ordersStore.getAll();
                req.onsuccess = () => res(req.result);
            });
            
            if (Array.isArray(orders)) {
                orders.forEach(order => {
                    if (!validIds.has(order.id)) ordersStore.delete(order.id);
                });
            }
            
            await new Promise(res => { tx.oncomplete = res; });
        } catch (e) {
            console.warn('Order cleanup failed', e);
        }
    }

    async function initializeApp() {
        // 1. PDF.js Worker Setup
        if (typeof pdfjsLib !== 'undefined') {
            pdfjsLib.GlobalWorkerOptions.workerSrc = './pdf.worker.min.js';
            const workerScript = document.createElement('script');
            workerScript.src = './pdf.worker.min.js';
            workerScript.integrity = 'sha384-cdzss87ZwpiG252tPQexupMwS1W1lTzzgy/UlNUHXW6h8aaJpBizRQk9j8Vj3zw9';
            workerScript.crossOrigin = 'anonymous';
            document.head.appendChild(workerScript);
        }

        // 2. Setup Inputs and Delegates
        addTimeInputMasks();
        if (typeof setupWaypointDelegation === 'function') setupWaypointDelegation();

        // 3. Streamlined File Upload Handler
        const fileInput = document.getElementById('ofp-file-in');
        if (fileInput) {
            fileInput.onchange = async (e) => {
                const files = Array.from(e.target.files);
                if (files.length === 0) return;
                
                setOFPLoadedState(true);
                
                if (files.length === 1) {
                    await runAnalysis(files[0], false);
                }
                
                e.target.value = ''; // Reset input
            };
        }
        
        // 4. Efficient Event Binding for Real-Time Calculations
        const bindGroup = (ids, handler) => {
            ids.forEach(id => {
                const el = document.getElementById(id);
                if (el) el.addEventListener('input', handler);
            });
        };

        bindGroup(['j-out','j-off','j-on','j-in'], debounce(calculateTripTimeForJourneyLog, 300));
        bindGroup(['j-init', 'j-uplift-w', 'j-calc-ramp', 'j-act-ramp', 'j-shut', 'j-burn', 'j-uplift-vol', 'j-disc', 'j-slip', 'j-slip-2'], debounce(calculateFuelForJourneyLog, 300));
        
        const ofpAtdInput = document.getElementById('ofp-atd-in');
        if (ofpAtdInput && typeof debouncedFullRecalc === 'function') {
            ofpAtdInput.addEventListener('input', debouncedFullRecalc);
        }
            
        const extraKgInput = document.getElementById('front-extra-kg');
        if (extraKgInput) {
            extraKgInput.addEventListener('input', debounce(() => {
                if (typeof calculatePICBlock === 'function') calculatePICBlock();
                if (typeof updateFlighLogTablesIncremental === 'function') updateFlighLogTablesIncremental();
            }, 300));
        }

        // 5. Load Journey Template
        try {
            const templateBlob = typeof loadJourneyTemplateFromDB === 'function' ? await loadJourneyTemplateFromDB() : null;
            if (templateBlob) journeyLogTemplateBytes = await templateBlob.arrayBuffer();
        } catch (e) {
            if (typeof deleteJourneyTemplateFromDB === 'function') await deleteJourneyTemplateFromDB().catch(() => {});
        }
        
        // 6. OFFLINE AUTO-LOAD LOGIC
        try {
            const activeId = localStorage.getItem('activeOFPId');
            if (activeId) {
                // Let the robust activateOFP function do all the heavy lifting
                await activateOFP(activeId, false).catch(e => {
                    console.warn("Failed to auto-activate OFP on startup:", e);
                    localStorage.removeItem('activeOFPId');
                    setOFPLoadedState(false);
                });
            } else {
                // Fallback for legacy single-store data
                const legacyBlob = typeof loadPdfFromDB === 'function' ? await loadPdfFromDB().catch(() => null) : null;
                if (!legacyBlob || legacyBlob.size === 0) {
                    setOFPLoadedState(false);
                }
            }
            // Load user persistent state (duty times, dark mode, etc)
            if (typeof loadState === 'function') await loadState();
        } catch (e) {
            console.error("Auto-load error:", e);
            if (typeof loadState === 'function') await loadState();
            setOFPLoadedState(false);
        }

        // 7. Background Cleanup & UI Routing
        await migrateLegacyState();
        await cleanupOrphanedOrders();

        const allOFPs = await getCachedOFPs();
        if (allOFPs.length > 0 && !localStorage.getItem('activeOFPId')) {
            setOFPLoadedState(false);
        }

        if (typeof updateFloatingButtonVisibility === 'function') updateFloatingButtonVisibility();
    }

    async function getOFPById(id) {
        const db = await getDB();
        return new Promise((resolve, reject) => {
            const request = db.transaction("ofps", "readonly").objectStore("ofps").get(Number(id));
            request.onsuccess = () => request.result ? resolve(request.result) : reject(new Error(`OFP ${id} not found`));
            request.onerror = (e) => reject(e.target.error);
        });
    }

    window.deleteOFP = async function(id) {
        const confirmed = await createModal({
            title: 'Delete OFP',
            message: 'Are you sure you want to delete this OFP?',
            confirmText: 'Delete',
            cancelText: 'Cancel',
            type: 'error',
            icon: '🗑️',
            centered: true
        });
        if (!confirmed) return;
        
        try {
            await deleteOFPFromDB(id);
            // Fetch cached list ONCE instead of multiple times
            const remainingOFPs = await getCachedOFPs(true); 
            
            if (localStorage.getItem('activeOFPId') === String(id)) {
                localStorage.removeItem('activeOFPId');
                
                if (remainingOFPs.length == 0) {
                    setOFPLoadedState(false);
                    clearOFPInputs();
                    window.ofpPdfBytes = null;
                }
            }
            
            await renumberOFPOrders();
            showToast("OFP deleted", 'success');
            if (typeof updateUploadButtonVisibility === 'function') updateUploadButtonVisibility();
        } catch (error) {
            console.error("Error deleting OFP:", error);
            showToast("Failed to delete OFP", 'error');
        }
    };

    window.activateOFP = async function(id, switchTab = true) {
        if (isActivating) return showToast('Activation in progress', 'info');
        isActivating = true;

        try {
            const numericId = Number(id);
            if (isNaN(numericId)) throw new Error('Invalid OFP ID');

            // Single unified retry loop to grab the full OFP data
            let ofp = null;
            for (let attempt = 1; attempt <= 3; attempt++) {
                try {
                    ofp = await getOFPById(numericId);
                    if (ofp && ofp.data) break;
                } catch (err) {
                    if (attempt === 3) throw new Error(`OFP ${numericId} data not found after 3 attempts`);
                }
                await new Promise(r => setTimeout(r, 200));
            }

            if (ofp.finalized) return; // Ignore locked OFPs

            // Lock in active state and prep UI
            localStorage.setItem('activeOFPId', numericId);
            if (typeof clearOFPInputs === 'function') clearOFPInputs();
            setOFPLoadedState(true);

            window.ofpPdfBytes = await ofp.data.arrayBuffer();
            window.originalFileName = ofp.fileName || "Logged_OFP.pdf";
            
            // Run analysis to rebuild the base PDF parameters
            await runAnalysis(ofp.data, true);

            // Fetch user inputs (handles new database store AND legacy fallback)
            const userData = await loadOFPUserData(numericId) || {};
            const waypointsToRestore = userData.userWaypoints || ofp.userWaypoints || [];
            const inputsToRestore = userData.userInputs || ofp.userInputs || {};

            // 1. Restore Waypoint Logs
            if (waypointsToRestore.length > 0 && typeof waypoints !== 'undefined') {
                waypointsToRestore.forEach((data, i) => {
                    if (i < waypoints.length) {
                        if (data.ato) safeSet(`o-a-${i}`, data.ato);
                        if (data.fuel) safeSet(`o-f-${i}`, data.fuel);
                        if (data.notes) safeSet(`o-n-${i}`, data.notes);
                        if (data.agl) safeSet(`o-agl-${i}`, data.agl);
                    }
                });
                if (typeof runFlightLogCalculations === 'function') runFlightLogCalculations();
                if (typeof syncLastWaypoint === 'function') syncLastWaypoint();
            }

            // 2. Restore Standard Inputs
            if (Object.keys(inputsToRestore).length > 0) {
                const drawings = ['signature', 'front-atis-drawing', 'front-atc-drawing'];
                Object.keys(inputsToRestore).forEach(inputId => {
                    if (!drawings.includes(inputId)) safeSet(inputId, inputsToRestore[inputId]);
                });

                // 3. Restore Drawings (Needs brief delay for Canvas to render)
                setTimeout(() => {
                    if (inputsToRestore.signature && pads?.main?.pad) pads.main.pad.fromDataURL(inputsToRestore.signature);
                    if (inputsToRestore['front-atis-drawing'] && pads?.atis?.pad) pads.atis.pad.fromDataURL(inputsToRestore['front-atis-drawing']);
                    if (inputsToRestore['front-atc-drawing'] && pads?.atc?.pad) pads.atc.pad.fromDataURL(inputsToRestore['front-atc-drawing']);
                }, 200);
            }

            // Restore crew members to memory & refresh TO/LDG lists
            if (userData.crewData && Array.isArray(userData.crewData)) {
                window.crewData = userData.crewData;
                if (typeof updateCrewDatalists === 'function') {
                    updateCrewDatalists();
                }
            }

            // MIGRATION CLEAR-OUT: Move legacy data to the new DB format and wipe it from the main object
            if (ofp.userWaypoints || ofp.userInputs) {
                await saveOFPUserData(numericId, waypointsToRestore, inputsToRestore);
                await updateOFP(numericId, { userWaypoints: undefined, userInputs: undefined });
            }

            if (switchTab) {
                const summaryBtn = document.querySelector('.nav-btn[data-tab="summary"], .nav-btn[onclick*="summary"]');
                if (summaryBtn) (typeof window.showTab === 'function') ? window.showTab('summary', summaryBtn) : summaryBtn.click();
            }

            showToast(`Activated: ${ofp.flight}`, 'success');
            if (typeof updateUploadButtonVisibility === 'function') updateUploadButtonVisibility();
            if (typeof updateEmptyStates === 'function') await updateEmptyStates();

        } catch (error) {
            showToast(`Failed to activate OFP: ${error.message}`, 'error');
        } finally {
            isActivating = false;
        }
    };

    async function prepareForManualUpload() {
        if (typeof clearOFPInputs === 'function') clearOFPInputs();
        const legForm = document.getElementById('leg-input-form');
        if (legForm) legForm.style.display = 'block';
    }

    async function handleReplacement(existingOFP, blob, metadata, previouslyActiveId, isBatch) {
        const wasActive = existingOFP.isActive || false;
        const isActiveState = isBatch ? false : wasActive; // Batches never activate

        await updateOFP(existingOFP.id, {
            data: blob,
            fileName: blob.name || "Logged_OFP.pdf",
            uploadTime: new Date().toISOString(),
            ...metadata,
            finalized: false,
            loggedPdfData: null,
            isActive: isActiveState,
            order: existingOFP.order
        });

        if (isBatch && wasActive) localStorage.removeItem('activeOFPId');
        await getCachedOFPs(true);

        // If a single file upload bumped out an inactive file, re-activate the real active file.
        if (!wasActive && !isBatch && previouslyActiveId && previouslyActiveId !== String(existingOFP.id)) {
            await activateOFP(previouslyActiveId, false);
        }

        setOFPLoadedState(isActiveState);
        showToast(`OFP updated: ${metadata.flight} ${isActiveState ? '(active)' : '(inactive)'}`, 'success');
    }

    async function handleNewOFP(blob, metadata, isBatch) {
        const currentActiveId = localStorage.getItem('activeOFPId');
        const shouldActivate = !currentActiveId && !isBatch; // Only auto-activate if nothing else is active AND it's not a batch

        await saveOFPToDB(blob, metadata, shouldActivate);
        await getCachedOFPs(true);

        setOFPLoadedState(shouldActivate);
        
        if (shouldActivate) {
            showToast(`OFP saved & activated: ${metadata.flight}`, 'success');
        } else {
            // Restore previous active if it wasn't a batch upload
            if (currentActiveId && !isBatch) await activateOFP(currentActiveId, false);
            showToast(`OFP saved ${currentActiveId ? '(inactive)' : ''}: ${metadata.flight}`, 'success');
        }
    }

    function clearOFPInputs() {
        if (typeof PERSISTENT_INPUT_IDS !== 'undefined') {
            PERSISTENT_INPUT_IDS.forEach(id => safeSet(id, ''));
        }
        safeSet('ofp-atd-in', '');

        waypoints = []; 
        alternateWaypoints = []; 
        fuelData = []; 
        blockFuelValue = 0;
            
        // Reset Tables
        ['ofp-tbody', 'altn-tbody', 'fuel-tbody'].forEach(id => {
            const tb = document.getElementById(id);
            if(tb) tb.innerHTML = '';
        });
        
        // Reset Text Displays (-)
        ['view-min-block', 'view-pic-block', 'view-mtow', 'view-mlw', 'view-mzfw', 'view-mpld', 'view-fcap', 'view-dow', 'view-tow', 'view-lw', 'view-zfw', 'view-flt', 'view-reg', 'view-date', 'view-std-text', 'view-sta-text', 'view-dep', 'view-dest', 'view-altn', 'view-altn2', 'view-dest-route', 'view-altn-route', 'view-ci', 'view-etd-text', 'view-eta-text', 'view-era', 'view-crz-wind-temp', 'view-seats-stn-jmp'].forEach(id => safeText(id, '-'));

        if (pads?.atis?.pad) pads.atis.pad.clear();
        if (pads?.atc?.pad) pads.atc.pad.clear();
        
        waypointATOCache = [];
        alternateATOCache = [];
        waypointFuelCache = [];
        takeoffFuelInput = null;
        waypointTableCache = { waypoints: [], alternateWaypoints: [], lastUpdate: 0 };
    }

// ==========================================
// 4. VALIDATIONS
// ==========================================
    
    window.validateOFPInputs = function() {
        const flt = el('j-flt')?.value || el('view-flt')?.innerText;
        const date = el('j-date')?.value || el('view-date')?.innerText;
        const alt1 = el('front-altm1')?.value;
        const summaryOK = !!flt && !!date && !!alt1;
        const fuelOK = typeof blockFuelValue !== 'undefined' && blockFuelValue > 0;

        let flightLogOK = false;
        const atoInputs = document.querySelectorAll('[id^="o-a-"]');
        for (let input of atoInputs) {
            if (input.value && input.value.trim() !== '') {
                flightLogOK = true;
                break;
            }
        }

        let journeyOK = false;
        const rawCurrentFlight = el('j-flt')?.value || el('view-flt')?.innerText || el('view-flt')?.textContent || '';
        
        // Helper to strip non-alphanumeric chars (e.g., "KC 230" -> "KC230", "230" -> "230")
        const cleanNum = str => String(str || '').replace(/[^a-z0-9]/gi, '').toUpperCase();
        const currentClean = cleanNum(rawCurrentFlight);

        if (dailyLegs && dailyLegs.length > 0) {
            journeyOK = dailyLegs.some(leg => {
                const legFltClean = cleanNum(leg['j-flt'] || leg['view-flt']);
                
                // Flexible Flight Match: Exact match OR partial numeric match ("KC230" matches "230")
                const flightMatches = !currentClean || 
                                     !legFltClean || 
                                     currentClean === legFltClean || 
                                     currentClean.endsWith(legFltClean) || 
                                     legFltClean.endsWith(currentClean);

                // Flexible Out/In time check
                const hasOut = !!(leg['j-out'] || leg['j-off'] || leg['j-atd']);
                const hasIn  = !!(leg['j-in']  || leg['j-on']);

                return flightMatches && hasOut && hasIn;
            });
        }

        const signatureOK = pads?.main?.pad && !pads.main.pad.isEmpty();

        const checks = [
            { label: "Flight Summary", valid: summaryOK },
            { label: "Fuel", valid: fuelOK },
            { label: "Flight Log", valid: flightLogOK },
            { label: "Journey Log (current flight)", valid: journeyOK },
            { label: "Signature", valid: signatureOK }
        ];

        const list = el('validation-list');
        if (list) {
            list.innerHTML = checks.map(c => 
                `<div class="checklist-item">
                    <span>${typeof sanitizeHTML === 'function' ? sanitizeHTML(c.label) : c.label}</span>
                    <span class="${c.valid ? 'status-ok' : 'status-fail'}">${c.valid ? '✔' : '✖'}</span>
                </div>`
            ).join('');
            
            const valid = checks.every(c => c.valid);
            const sendBtn = el('btn-send-ofp');
            if (sendBtn) {
                sendBtn.disabled = !valid;
            }
        }
    };

    window.validateAltimeter = function(el) {
        // Allows negative signs and up to 4 digits cleanly
        const match = el.value.match(/^-?\d{0,4}/);
        if (match) el.value = match[0];
    };

    function validateTimeInputs(timeStr, fieldName = '') {
        if (!timeStr) return { valid: true, value: '' };
        
        const isTimeField = /(Time|ATD|ATO|STD|STA|DUTY|FDP|out|off|on|in)/i.test(fieldName);
        
        if (!isTimeField) return { valid: true, value: timeStr };
        
        let cleanTime = timeStr.replace(/[^0-9:]/g, '');
        
        // Auto-insert colon for exactly 4 digits
        if (cleanTime.length === 4 && !cleanTime.includes(':')) {
            cleanTime = cleanTime.substring(0, 2) + ':' + cleanTime.substring(2, 4);
        }
        
        // Final sanity check before parsing
        const timeRegex = /^(\d{1,2}):([0-5]\d)$/;
        const match = cleanTime.match(timeRegex);
        
        if (!match) {
            throw new Error(`Invalid time format${fieldName ? ' for ' + fieldName : ''}. Use HH:MM`);
        }
        
        const hours = parseInt(match[1], 10);
        const minutes = parseInt(match[2], 10);
        
        // Ensure standard clock times (STD/STA/ATD/ATO) stay under 24
        const isClockTime = /(STD|STA|ATD|ATO|out|off|on|in)/i.test(fieldName);
        if (isClockTime && hours >= 24) {
            throw new Error(`${fieldName} time must be between 00:00 and 23:59`);
        }
        
        // Ensure cumulative duty times stay realistic
        const isDutyTime = /(DUTY|FDP)/i.test(fieldName);
        if (isDutyTime && hours > 48) {
            throw new Error(`${fieldName} cannot exceed 48 hours`);
        }
        
        // Re-pad the string nicely (e.g., "5:30" becomes "05:30")
        return { 
            valid: true, 
            value: `${hours.toString().padStart(2, '0')}:${minutes.toString().padStart(2, '0')}` 
        };
    }

    function addTimeInputMasks() {
        const timeElements = new Set();
        
        document.querySelectorAll('input[type="time"]').forEach(el => timeElements.add(el));
        
        ['j-out', 'j-off', 'j-on', 'j-in', 'j-night', 'j-night-calc', 'j-duty-start', 'j-cc-duty-start', 'j-max-fdp', 'j-std'].forEach(id => {
            const el = document.getElementById(id);
            if (el) timeElements.add(el);
        });
        
        for (let i = 0; i < 20; i++) {
            ['o-a-', 'a-a-'].forEach(prefix => {
                const el = document.getElementById(`${prefix}${i}`);
                if (el) timeElements.add(el);
            });
        }
        
        timeElements.forEach(input => {
            if (!input.placeholder) input.placeholder = 'HH:MM';
            
            // Allow numeric keyboards to trigger natively on mobile
            input.pattern = '[0-9]*'; 
            input.inputMode = 'numeric';
            
            input.addEventListener('input', function(e) {
                // Ignore formatting if user is explicitly deleting characters
                if (e.inputType === 'deleteContentBackward') return;
                
                let value = e.target.value.replace(/[^0-9]/g, '');
                
                if (value.length > 4) value = value.substring(0, 4);
                if (value.length > 2) value = value.substring(0, 2) + ':' + value.substring(2);
                
                e.target.value = value;
            });
        });
    }

    function handleWaypointInput(e) {
        const target = e.target;
        const id = target.id;
        if (!id) return;

        if (id.startsWith('o-a-') || id.startsWith('a-a-')) {
            const [prefix, , idx] = id.split('-');
            const index = parseInt(idx, 10);
            const isTO = (index === 0 && prefix === 'o');
            
            if (isTO) {
                try {
                    const validated = validateTimeInputs(target.value, 'Takeoff Time');
                    target.value = validated.value;
                    updateTakeoffTime(validated.value);
                    debouncedFullRecalc();
                } catch (error) {
                    alert(error.message);
                    target.value = '';
                }
            } else {
                debouncedSyncLastWaypoint();
            }
            debouncedSave();
        }
        else if (id.startsWith('o-f-') || id.startsWith('a-f-')) {
            const [prefix, , idx] = id.split('-');
            const index = parseInt(idx, 10);
            const isTO = (index === 0 && prefix === 'o');
            
            if (isTO) runFlightLogCalculations();
            
            debouncedSyncLastWaypoint();
            debouncedSave();
        }
        else if (id.startsWith('o-n-') || id.startsWith('a-n-')) {
            debouncedSave();
        }
        else if (id.startsWith('o-agl-') || id.startsWith('a-agl-')) {
            debouncedUpdateCruiseLevel();
            debouncedSave();
        }
    }

    function handleWaypointChange(e) {
        const target = e.target;
        const id = target.id;
        if (!id) return;

        if (id.startsWith('o-a-') || id.startsWith('a-a-')) {
            try {
                // Ensure fieldName is passed so the validation knows to check the hours!
                const validated = validateTimeInputs(target.value, 'ATO');
                target.value = validated.value;
            } catch (error) {
                alert(error.message);
                target.value = '';
            }
        }
    }

    function setupWaypointDelegation() {
        // Grouping listeners onto the shared parent tables
        ['ofp-tbody', 'altn-tbody'].forEach(id => {
            const tbody = document.getElementById(id);
            if (tbody) {
                tbody.addEventListener('input', handleWaypointInput);
                tbody.addEventListener('change', handleWaypointChange);
            }
        });
    }

// ==========================================
// 5. DATA EXTRACTION FROM OFP
// ==========================================
    
    async function getLinesFromPDFPage(page) {
        const content = await page.getTextContent();
        const items = content.items;
        
        // Group items by their vertical Y coordinate
        const linesObj = {};
        items.forEach(item => {
            const y = Math.round(item.transform[5]); 
            if (!linesObj[y]) linesObj[y] = [];
            linesObj[y].push(item);
        });

        // Sort Y coordinates top to bottom
        const yCoords = Object.keys(linesObj).sort((a, b) => b - a);

        // Sort items left-to-right and join into clean string lines
        return yCoords.map(y => {
            const lineItems = linesObj[y].sort((a, b) => a.transform[4] - b.transform[4]);
            return lineItems.map(item => item.str).join(' ').replace(/\s+/g, ' ').trim();
        });
    }

    function extractFuelData(lines) {
        fuelData = []; blockFuelValue = 0;
        
        lines.forEach(line => {
            if (line.startsWith('ALTN ')) {
                const m = line.match(/ALTN\s+([A-Z]{3,4})\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "ALTN", time: m[2], fuel: m[3], remarks: m[1] });
            } 
            else if (line.startsWith('FINAL RESERVE')) {
                const m = line.match(/FINAL RESERVE\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "FINAL RESERVE", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('MIN DIVERSION')) {
                const m = line.match(/MIN DIVERSION\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "MIN DIVERSION", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('CONTINGENCY')) {
                const m = line.match(/CONTINGENCY\s+(?:(\d+%\s*(?:ERA)?|5M)\s+)?([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "CONTINGENCY", time: m[2], fuel: m[3], remarks: m[1] || "" });
            } 
            else if (line.startsWith('MIN ADDITIONAL')) {
                const m = line.match(/MIN ADDITIONAL\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "MIN ADDITIONAL", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('TOTAL RESERVE')) {
                const m = line.match(/TOTAL RESERVE\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "TOTAL RESERVE", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('TRIP')) {
                const m = line.match(/TRIP\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "TRIP", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('ENDURANCE')) {
                const m = line.match(/ENDURANCE\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "ENDURANCE", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('TAXI')) {
                const m = line.match(/TAXI\s+(\d+)/);
                if (m) fuelData.push({ name: "TAXI", time: "-", fuel: m[1], remarks: "" });
            } 
            else if (line.startsWith('EXTRA')) {
                const m = line.match(/EXTRA\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "EXTRA", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('TANKERING')) {
                const m = line.match(/TANKERING\s+([\d.]+)\s+(\d+)/);
                if (m) fuelData.push({ name: "TANKERING", time: m[1], fuel: m[2], remarks: "" });
            } 
            else if (line.startsWith('BLOCK FUEL')) {
                const m = line.match(/BLOCK FUEL\s+([\d.]+)\s+(\d+)/);
                if (m) {
                    fuelData.push({ name: "BLOCK FUEL", time: m[1], fuel: m[2], remarks: "" });
                    blockFuelValue = parseInt(m[2]);
                }
            } 
            else if (line.startsWith('MINIMUM BLOCK')) {
                const m = line.match(/MINIMUM BLOCK\s+(\d+)/);
                if (m) safeText('view-min-block', m[1] + " kg");
            }
        });
    }

    function extractWeights(lines) {
        if (!lines || !Array.isArray(lines)) return;

        // Join lines into a single searchable string
        const fullText = lines.map(l => l.replace(/[\u200B-\u200D\uFEFF]/g, '').trim()).join(' ');

        const weightMap = {
            'view-mtow': '-', 'view-mlw': '-', 'view-mzfw': '-', 'view-mpld': '-', 'view-fcap': '-', 'view-dow': '-',
            'view-tow': '-', 'view-lw': '-', 'view-zfw': '-', 'view-pld': '-'
        };

        // Key-Value map matching exact headers to their numbers on the same line
        const mappings = [
            { id: 'view-mtow', key: 'MTOW' },
            { id: 'view-mlw',  key: 'MLW'  },
            { id: 'view-mzfw', key: 'MZFW' },
            { id: 'view-mpld', key: 'MPLD' },
            { id: 'view-fcap', key: 'FCAP' },
            { id: 'view-dow',  key: 'DOW'  },
            { id: 'view-tow',  key: 'TOW'  },
            { id: 'view-lw',   key: 'LW'   },
            { id: 'view-zfw',  key: 'ZFW'  },
            { id: 'view-pld',  key: 'PLD'  }
        ];

        mappings.forEach(item => {
            // Match word boundary + Label + optional space/colon + 4-to-5 digit number
            // Using negative lookbehind (?<!M) for TOW so it doesn't trigger on MTOW
            let pattern;
            if (item.key === 'TOW') {
                pattern = /(?<!M)\bTOW\s+(\d{4,5})\b/i;
            } else if (item.key === 'ZFW') {
                pattern = /(?<!M)\bZFW\s+(\d{4,5})\b/i;
            } else if (item.key === 'PLD') {
                pattern = /(?<!M)\bPLD\s+(\d{4,5})\b/i;
            } else if (item.key === 'LW') {
                pattern = /(?<!M)\bLW\s+(\d{4,5})\b/i;
            } else {
                pattern = new RegExp(`\\b${item.key}\\s+(\\d{4,5})\\b`, 'i');
            }

            const match = fullText.match(pattern);
            if (match) {
                weightMap[item.id] = match[1];
            }
        });

        // Safe DOM Injection
        Object.keys(weightMap).forEach(id => {
            safeText(id, weightMap[id]);
        });
    }

    function extractRoutes(lines) {
        if (!lines || !Array.isArray(lines)) return;

        // Reconstruct the full text block so split line tokens don't break string matching
        const fullText = lines.map(l => l.replace(/[\u200B-\u200D\uFEFF]/g, '').trim()).join(' ');

        let destRoute = '-', altnRoute = '-', altn2Route = '-';

        // 1. Extract DEST ROUTE
        // Matches "DEST ROUTE:" up until ALTN ROUTE, FUEL, or REMARKS
        const destMatch = fullText.match(/\bDEST\s+ROUTE[:\s]+([\s\S]*?)(?=\bALTN\s*1?\s+ROUTE\b|\bALTN\s*2\s+ROUTE\b|\bFUEL\b|\bRMK\b|\bREMARKS?\b|$)/i);
        if (destMatch && destMatch[1]) {
            destRoute = destMatch[1].replace(/\s+/g, ' ').trim();
        }

        // 2. Extract ALTN / ALTN1 ROUTE
        const altnMatch = fullText.match(/\bALTN\s*1?\s+ROUTE[:\s]+([\s\S]*?)(?=\bALTN\s*2\s+ROUTE\b|\bFUEL\b|\bRMK\b|\bREMARKS?\b|$)/i);
        if (altnMatch && altnMatch[1]) {
            altnRoute = altnMatch[1].replace(/\s+/g, ' ').trim();
        }

        // 3. Extract ALTN2 ROUTE (if present)
        const altn2Match = fullText.match(/\bALTN\s*2\s+ROUTE[:\s]+([\s\S]*?)(?=\bFUEL\b|\bRMK\b|\bREMARKS?\b|$)/i);
        if (altn2Match && altn2Match[1]) {
            altn2Route = altn2Match[1].replace(/\s+/g, ' ').trim();
        }

        // Clean up any stray trailing colons or punctuation
        const clean = (str) => {
            if (!str || str === '-') return '-';
            let s = str.trim();
            if (s.startsWith(':')) s = s.substring(1).trim();
            return s || '-';
        };

        // DOM Injection
        safeText('view-dest-route', clean(destRoute));
        safeText('view-altn-route', clean(altnRoute));

        const altn2Id = document.getElementById('view-altn2-route') ? 'view-altn2-route' : 'view-altn2';
        safeText(altn2Id, clean(altn2Route));
    }
    
    function extractAdditionalFlightInfo(lines) {
        let row1Text = "-", row2Text = "-", maxSR = "";
        
        const row1Line = lines.find(l => l.includes('CRZ WIND') && l.includes('AVG TEMP'));
        if (row1Line) {
            const match = row1Line.match(/CRZ WIND\s+(.*?)\s+AVG TEMP\s+(.*?)\s+ISA DEV\s+(.*?)\s+LOWEST TEMP\s+(.*?)\s+MAX SR\s+(\d+)/i);
            if (match) {
                maxSR = match[5];
                row1Text = `CRZ WIND ${match[1]} AVG TEMP ${match[2]} ISA DEV ${match[3]} LOWEST TEMP ${match[4]} MAX SR ${match[5]}`;
            }
        }
        
        const row2Line = lines.find(l => l.includes('IDLE/PERF') && l.includes('SEATS'));
        if (row2Line) {
            const match = row2Line.match(/IDLE\/PERF\s+(.*?)\s+SEATS\s+(.*?)\s+STN\s+(.*?)\s+JMP\s+(\d+)/i);
            if (match) {
                row2Text = `IDLE/PERF ${match[1]} SEATS ${match[2]} STN ${match[3]} JMP ${match[4]}`;
            } else {
                row2Text = row2Line; // Fallback to raw line
            }
        }
        
        safeText('view-crz-wind-temp', row1Text);
        safeText('view-seats-stn-jmp', row2Text);
        
        return { row1: row1Text, row2: row2Text, maxSR: maxSR };
    }

    function extractMetadataFromUI() {
        let tripTime = '';
        
        // Try getting trip time from fuelData array first
        const tripEntry = fuelData.find(item => item.name === "TRIP");
        if (tripEntry && tripEntry.time) {
            tripTime = tripEntry.time.replace('.', ':');
        } else {
            // Fallback to DOM only if array is empty
            const tripRow = Array.from(document.querySelectorAll('#fuel-tbody tr'))
                                 .find(row => row.cells[0]?.innerText === 'TRIP');
            if (tripRow) tripTime = tripRow.cells[1].innerText;
        }

        // Clean DOM extraction for the rest
        const crzEl = document.getElementById('view-crz-wind-temp');
        const maxSR = (crzEl?.innerText || '').match(/MAX SR\s+(\d{1,2})/i)?.[1] || '';

        return {
            flight: document.getElementById('view-flt')?.innerText || 'N/A',
            date: document.getElementById('view-date')?.innerText || 'N/A',
            dep: document.getElementById('view-dep')?.innerText || 'N/A',
            dest: document.getElementById('view-dest')?.innerText || 'N/A',
            tripTime,
            maxSR
        };
    }

    function extractMainPageCoordinates(items) {
        // Optimized to stop checking once it finds a match for a specific item
        items.forEach(item => {
            const raw = item.str.toUpperCase();
            if (raw.includes('ALTM1')) frontCoords.altm1 = item;
            else if (raw.includes('ALTM2')) frontCoords.altm2 = item;
            else if (raw.includes('ATIS')) frontCoords.atis = item;
            else if (raw.includes('CLRNC')) frontCoords.atcLabel = item;
            else if (raw.includes('STBY')) frontCoords.stby = item;
            else if (raw.includes('PIC') && raw.includes('BLOCK')) frontCoords.picBlockLabel = item;
            else if (raw.includes('REASON')) frontCoords.reasonLabel = item;
        });
    }

    function processWaypointsList() {
        const dest = document.getElementById('view-dest')?.innerText || "ZZZZ";
        let splitIndex = -1;

        // Attempt 1: Split at Destination Name
        splitIndex = waypoints.findIndex(wp => wp.name === dest);
        if (splitIndex !== -1) splitIndex += 1; // Include the dest waypoint

        // Attempt 2: Mathematical / Phase fallback
        if (splitIndex === -1) {
            for (let i = 1; i < waypoints.length; i++) {
                const fuelDrop = waypoints[i-1].fob - waypoints[i].fob;
                // If fuel drops dramatically, or we hit Top Of Descent
                if ((fuelDrop > 1000 && fuelDrop > (waypoints[i-1].fob * 0.1))) {
                    splitIndex = i; break;
                }
                if (waypoints[i].name.includes('TOD') || waypoints[i].name.includes('DES')) {
                    splitIndex = i + 1; break;
                }
            }
        }

        // Apply the split
        if (splitIndex > 0 && splitIndex < waypoints.length) {
            alternateWaypoints = waypoints.slice(splitIndex);
            waypoints = waypoints.slice(0, splitIndex);
        } else {
            alternateWaypoints = [];
        }
    }

    function extractRequestNumber(textOrLines) {
        // Accepts either our new array format or legacy strings
        const lines = Array.isArray(textOrLines) ? textOrLines : textOrLines.split('\n');
        
        // Find the line holding the request, then extract it instantly
        const reqLine = lines.find(line => /REQUEST\s*#\s*\d+/i.test(line));
        if (reqLine) {
            const match = reqLine.match(/REQUEST\s*#\s*(\d+)/i);
            return match ? match[1] : '';
        }
        return '';
    }

    function extractNOTAMs(fullText) {
        // Convert to array if passed as legacy string
        const lines = Array.isArray(fullText) ? fullText : fullText.split('\n');
        const notams = [];
        let currentNotam = null;

        // Triggers to start/stop saving a NOTAM block
        const notamStartRegex = /^(?:-\s*)?([A-Z]{4})\s+([A-Z]{1,2}\d{4}\/\d{2})|^NOTAM\s*([A-Z]{4})\s+([A-Z]{1,2}\d{4}\/\d{2})/i;
        const stopMarkers = ['ARRIVAL:', 'OTHER:', 'DEPARTURE:', '---', 'PAGE', 'FLY ARYSTAN BRIEF', 'AIR ASTANA BRIEF', 'FIR:', 'REGION:', 'NOT CLASSIFIED', 'FIRE AND RESCUE'];

        lines.forEach(line => {
            const trimmed = line.trim();
            if (!trimmed) return;
            const upper = trimmed.toUpperCase();

            // 1. Did we hit a stop marker? Dump the buffer and stop tracking.
            if (stopMarkers.some(m => upper.startsWith(m))) {
                if (currentNotam) { notams.push(currentNotam.join('\n')); currentNotam = null; }
                return;
            }

            // 2. Did we find the start of a new NOTAM? Save the old one and start a new buffer.
            if (notamStartRegex.test(trimmed)) {
                if (currentNotam) notams.push(currentNotam.join('\n'));
                currentNotam = [trimmed];
            } 
            // 3. Are we currently inside a NOTAM? Keep saving lines to the buffer.
            else if (currentNotam) {
                currentNotam.push(trimmed);
            }
        });
        
        // Push the final one in the buffer
        if (currentNotam) notams.push(currentNotam.join('\n'));

        // Filter valid NOTAMs based on strict aviation keywords
        const keywords = ['RWY', 'TWY', 'CLSD', 'U/S', 'NOT AVBL', 'WIP', 'FIRE', 'BIRD', 'BA', 'ICE', 'SNOW', 'SLUSH', 'ILS', 'VOR', 'NDB', 'DME', 'RNAV', 'GPS', 'RNP', 'APU', 'DE-ICING', 'STAND', 'ACFT', 'RWYCC', 'FROST', 'POOR', 'MEDIUM', 'NIL'];
        
        return notams.filter(n => {
            const up = n.toUpperCase();
            return n.length > 20 && keywords.some(kw => up.includes(kw));
        });
    }

    function extractWeather(fullText) {
        // Convert to array if passed as legacy string
        const lines = Array.isArray(fullText) ? fullText : fullText.split('\n');
        const weather = [];
        let currentWx = null;

        const wxStartRegex = /^(METAR|SPECI|TAF(?:\s+AMD)?)\s+([A-Z]{4})\b/i;
        const stopMarkers = ['OTHER:', 'DEPARTURE:', 'ARRIVAL:', '---', 'AIR ASTANA BRIEF', 'PAGE', 'NO AIRMET', 'NO PIREP', 'AIRMET', 'PIREP', 'FIR:', 'REGION:', 'NO TAF'];

        lines.forEach(line => {
            const trimmed = line.trim();
            if (!trimmed) return;
            const upper = trimmed.toUpperCase();

            // Stop markers or explicit "NO TAF" declarations
            if (stopMarkers.some(m => upper.startsWith(m)) || upper.includes('NO TAF')) {
                if (currentWx) { weather.push(currentWx.join('\n')); currentWx = null; }
                return;
            }

            if (wxStartRegex.test(trimmed)) {
                if (currentWx) weather.push(currentWx.join('\n'));
                currentWx = [trimmed];
            } else if (currentWx) {
                currentWx.push(trimmed);
            }
        });

        if (currentWx) weather.push(currentWx.join('\n'));

        // Drop any that are too short to be real weather
        return weather.filter(w => w.length > 20);
    }

// ==========================================
// 5. CALCULATION LOGIC
// ==========================================
    
    window.runFlightLogCalculations = function() {
        const atd = el('ofp-atd-in')?.value || el('o-a-0')?.value || el('j-off')?.value;
        
        // 1. Find Taxi Fuel efficiently
        let taxiFuel = 200;
        if (typeof fuelData !== 'undefined' && Array.isArray(fuelData)) {
            const taxiEntry = fuelData.find(item => item.name === "TAXI");
            if (taxiEntry && taxiEntry.fuel) taxiFuel = parseInt(taxiEntry.fuel) || 200;
        }

        // 2. Find the latest ATO using our cache (no DOM lookups)
        let lastAtoMins = -1;
        let lastAtoIndex = -1;
        for (let i = waypoints.length - 1; i >= 0; i--) {
            const atoValue = waypointATOCache[i]?.value;
            if (atoValue) {
                const [h, m] = atoValue.split(':').map(Number);
                lastAtoMins = h * 60 + m;
                lastAtoIndex = i;
                break;
            }
        }

        // 3. Determine start fuel
        const pdfTakeoffFuel = waypoints[0]?.baseFuel ?? parseInt(waypoints[0]?.fob) ?? 0;
        const picBlockEl = el('view-pic-block');
        const picBlock = parseInt(picBlockEl?.value || picBlockEl?.textContent) || blockFuelValue || 0;
        
        const currentStartFuel = (takeoffFuelInput && takeoffFuelInput.value) 
            ? parseInt(takeoffFuelInput.value) || 0
            : (picBlock - taxiFuel);

        const delta = currentStartFuel - pdfTakeoffFuel;

        // 4. Update Waypoints Calculation
        waypoints.forEach((wp, index) => {
            if (wp.baseFuel === undefined) wp.baseFuel = parseInt(wp.fob) || 0;
            if (wp.baseFuel > 0) wp.fuel = wp.baseFuel + delta;

            if (index === 0 && wp.name === "TAKEOFF") {
                wp.eto = atd ? atd.replace(':', '') : "";
            } 
            else if (lastAtoIndex !== -1 && index > lastAtoIndex) {
                // Ripple Calculation
                const newEtoMins = lastAtoMins + (wp.totalMins - waypoints[lastAtoIndex].totalMins);
                const h = Math.floor((newEtoMins / 60) % 24).toString().padStart(2, '0');
                const m = Math.floor(newEtoMins % 60).toString().padStart(2, '0');
                wp.eto = h + m;
            } 
            else if (atd) {
                // Standard Calculation
                const [h, m] = atd.split(':').map(Number);
                const targetMins = (h * 60 + m) + wp.totalMins;
                const hh = Math.floor((targetMins / 60) % 24).toString().padStart(2, '0');
                const mm = Math.floor(targetMins % 60).toString().padStart(2, '0');
                wp.eto = hh + mm;
            } else {
                wp.eto = "";
            }
        });

        if (typeof updateAlternateETOs === 'function') updateAlternateETOs();
        if (typeof updateFlighLogTablesIncremental === 'function') updateFlighLogTablesIncremental();
        if (typeof updateFlighLogTablesIncremental === 'function') updateFlighLogTablesIncremental();
        
        if (typeof waypointTableCache !== 'undefined') waypointTableCache.lastUpdate = Date.now();
    };

    function calculatePICBlock() {
        const extraInput = el('front-extra-kg');
        const extra = parseInt(extraInput?.value) || 0;
        
        if (blockFuelValue > 0 || extra > 0) {
            safeSet('view-pic-block', (blockFuelValue + extra));
        } else {
            safeSet('view-pic-block', '');
        }
    }

    window.calculateExtraFuel = function() {
        const totalInput = el('view-pic-block');
        const extraInput = el('front-extra-kg');
        
        if (typeof blockFuelValue === 'undefined' || blockFuelValue === 0) return;
        
        const picTotal = parseInt(totalInput?.value) || 0;
        
        // Update the extra input field directly
        if (extraInput) extraInput.value = (picTotal - blockFuelValue) || '';
        
        runFlightLogCalculations();
    };

    async function getOFPCount() {
        const db = await getDB();
        if (!db.objectStoreNames.contains('ofps')) return 0;
        return new Promise((resolve, reject) => {
            const req = db.transaction('ofps', 'readonly').objectStore('ofps').count();
            req.onsuccess = () => resolve(req.result);
            req.onerror = (e) => reject(e.target.error);
        });
    }

    function minsToTime(m) {
        // Normalizes negative minutes seamlessly
        const total = m < 0 ? m + (1440 * Math.ceil(Math.abs(m) / 1440)) : m;
        
        const days = Math.floor(total / 1440);
        const rm = total % 1440;
        const h = Math.floor(rm / 60).toString().padStart(2, '0');
        const min = (rm % 60).toString().padStart(2, '0');
        
        return days > 0 ? `${h}:${min} (+${days}d)` : `${h}:${min}`;
    }

    function getDiff(start, end) {
        if (!start || !end) return "";
        
        // Extremely fast, single-pass Regex parser for both "HH:MM" and "HHMM"
        const parseTime = str => {
            const match = String(str).match(/^(\d{1,2}):?(\d{2})$/);
            return match ? { h: parseInt(match[1]), m: parseInt(match[2]) } : null;
        };
        
        const t1 = parseTime(start);
        const t2 = parseTime(end);
        if (!t1 || !t2) return "";
        
        const startMins = t1.h * 60 + t1.m;
        let endMins = t2.h * 60 + t2.m;
        
        // Auto-correct for midnight rollover (e.g., 23:00 to 02:00)
        if (endMins < startMins) endMins += 1440;
        
        const diffMins = endMins - startMins;
        const h = Math.floor(diffMins / 60).toString().padStart(2, '0');
        const m = (diffMins % 60).toString().padStart(2, '0');
        
        return `${h}:${m}`;
    }

    const parseTimeStr = (str) => {
        if (!str || !str.includes(':')) return 0;
        const [h, m] = str.split(':').map(Number);
        return (h * 60) + m;
    };

    window.calculateFuelForJourneyLog = function() {
        // High-speed DOM reader helpers
        const v = (id) => parseFloat(el(id)?.value) || 0;
        const has = (id) => !!el(id)?.value;

        const init = v('j-init'), uplift = v('j-uplift-w');
        const act = v('j-act-ramp'), shut = v('j-shut');

        // Calc Ramp & Discrepancy
        if (has('j-init') || has('j-uplift-w')) {
            const cr = init + uplift;
            safeSet('j-calc-ramp', cr);
            safeSet('j-disc', has('j-act-ramp') ? (act - cr) : '');
        } else {
            safeSet('j-calc-ramp', '');
            safeSet('j-disc', '');
        }

        // Trip Burn
        safeSet('j-burn', (has('j-act-ramp') && has('j-shut')) ? (act - shut) : '');
    };

    window.calculateTripTimeForJourneyLog = function() {
        const outT = el('j-out')?.value, inT = el('j-in')?.value;
        const offT = el('j-off')?.value, onT = el('j-on')?.value;

        safeSet('j-block', (outT && inT) ? getDiff(outT, inT) : '');
        safeSet('j-flight', (offT && onT) ? getDiff(offT, onT) : '');

        calcDutyLogic();
    };

    function calculateBaseMaxFDP(localStartMins) {
        const t = localStartMins % 1440;
        
        if (t < 300 || t >= 1020) return 660; // 17:00-04:59 (Flat lowest limit: 11:00)
        if (t >= 360 && t < 810) return 780;  // 06:00-13:29 (Flat max limit: 13:00)
        
        // 05:00 to 05:59: Increases by 15 mins every 15-minute step
        if (t >= 300 && t < 360) return 720 + (Math.floor((t - 300) / 15) * 15);
        
        // 13:30 to 16:59: Decreases by 15 mins every 30-minute step
        if (t >= 810 && t < 1020) return 765 - (Math.floor((t - 810) / 30) * 15);
        
        return 780; // Failsafe
    }

    window.recalcMaxFDP = function() {
        const fcTimeStr = el('j-duty-start')?.value;
        if (!fcTimeStr) return;

        const ccTimeStr = el('j-cc-duty-start')?.value || fcTimeStr;
        const fcMinsUTC = parseTimeStr(fcTimeStr);
        const ccMinsUTC = parseTimeStr(ccTimeStr);
        
        dutyStartTime = fcMinsUTC;
        const sectors = dailyLegs?.length || 1;

        // OM-A: timeband for CC shall be based on the time FC reports.
        // Convert UTC to local Home Base (KZ +300) assuming within 3 TZs or 48h
        const localFcMins = (fcMinsUTC + 300) % 1440;
        const baseFDP = calculateBaseMaxFDP(localFcMins);

        // Dynamic reporting difference between Flight Crew and Cabin Crew
        const reportingDiff = (fcMinsUTC - ccMinsUTC + 1440) % 1440;
        
        // OM-A: difference shall not exceed 1 hour
        const cappedDiff = Math.min(reportingDiff, 60); 

        // Sector reduction math
        const sectorDrop = sectors >= 5 ? 90 : (sectors === 4 ? 60 : (sectors === 3 ? 30 : 0));
        
        // 1. Find FC Max limit (apply floor of 660 mins / 11:00)
        const fcMax = Math.max(baseFDP - sectorDrop, 660);
        
        // 2. Add CC time difference directly to the FC's final limit
        const ccMax = fcMax + cappedDiff;

        safeSet('j-max-fdp', minsToTime(fcMax));
        
        const ccMaxInput = el('j-cc-max-fdp-hidden');
        if (ccMaxInput) ccMaxInput.value = minsToTime(ccMax);
    };

    function setCCMaxFDP(value) {
        safeSet('j-cc-max-fdp-hidden', value || "00:00");
    }

    window.calculateDutyValues = function(std, flt, dep, dest) {
        if (!std) return { fc: "00:00", cc: "00:00", max: "00:00", ccMax: "00:00" };

        const fltUpper = (flt || "").toUpperCase();
        const isKZR = fltUpper.includes('KZR') || fltUpper.includes('KC');
        const isAYN = fltUpper.includes('AYN') || fltUpper.includes('FS');

        const isDepKZ = (dep || "").toUpperCase().startsWith('UA');
        const isDestKZ = (dest || "").toUpperCase().startsWith('UA');

        // 1. Flight Crew offset
        let fcOffset = 60;
        if (isDepKZ) {
            if (isKZR) fcOffset = isDestKZ ? 75 : 90;
            else if (isAYN) fcOffset = isDestKZ ? 60 : 75;
        }

        // 2. Cabin Crew offset
        const ccOffset = (isKZR && isDepKZ) ? 15 : 0;

        const stdMins = parseTimeStr(std);

        // Calculate UTC reports
        const fcStartUTC = (stdMins - fcOffset + 1440) % 1440;
        const ccStartUTC = (fcStartUTC - ccOffset + 1440) % 1440;

        // Convert UTC to local Kazakhstan (UTC+5 = +300 mins) for FDP table
        const localStart = (fcStartUTC + 300) % 1440;
        const baseFDP = calculateBaseMaxFDP(localStart);
        const ccMaxFDP = baseFDP + Math.min(ccOffset, 60);

        return {
            fc: minsToTime(fcStartUTC),
            cc: minsToTime(ccStartUTC),
            max: minsToTime(baseFDP),
            ccMax: minsToTime(ccMaxFDP)
        };
    };

    window.calcDutyLogic = function() {
        let flt = (el('j-flt')?.value || "").trim();
        let dep = (el('j-dep')?.value || "").trim();
        let dest = (el('j-dest')?.value || "").trim();
        let std = (el('j-std')?.value || "").trim();

        // Fallback to daily legs array if UI is empty
        if ((!std || !flt) && dailyLegs && dailyLegs.length > 0) {
            const leg = dailyLegs[0];
            flt = leg['j-flt'] || "";
            dep = leg['j-dep'] || "";
            dest = leg['j-dest'] || "";
            std = leg['j-std'] || "";
        }

        if (!std) return;

        const dutyValues = calculateDutyValues(std, flt, dep, dest);

        const fcEl = el('j-duty-start');
        const ccEl = el('j-cc-duty-start');

        if (!fcEl?.value) safeSet('j-duty-start', dutyValues.fc);
        if (!ccEl?.value) safeSet('j-cc-duty-start', dutyValues.cc);

        dutyStartTime = parseTimeStr(el('j-duty-start')?.value);
        recalcMaxFDP();
    };

    function calculateNightDuty(startMinsUTC, endMinsUTC) {
        if (startMinsUTC == null || endMinsUTC == null) return "00:00";

        const start = startMinsUTC;
        const end = endMinsUTC < start ? endMinsUTC + 1440 : endMinsUTC;

        // Night window UTC: 21:00 to 23:59 (1260 to 1439)
        // Check overlap for current day and potential next day (if duty crosses midnight twice)
        const windows = [
            { s: 1260, e: 1439 },
            { s: 2700, e: 2879 } // Next day window (1260+1440 to 1439+1440)
        ];

        let overlap = 0;
        for (const w of windows) {
            const overlapStart = Math.max(start, w.s);
            const overlapEnd = Math.min(end, w.e);
            if (overlapStart < overlapEnd) {
                overlap += (overlapEnd - overlapStart);
            }
        }

        return minsToTime(overlap);
    }

    function getNightDutyForCrew(startMinsUTC) {
        if (startMinsUTC == null || !dailyLegs || dailyLegs.length === 0) return "00:00";
        
        const lastLeg = dailyLegs[dailyLegs.length - 1];
        if (!lastLeg || !lastLeg['j-in']) return "00:00";
        
        const endMinsUTC = parseTimeStr(lastLeg['j-in']);
        return calculateNightDuty(startMinsUTC, endMinsUTC);
    }

    function renderFlightLogTables(forceRedraw = false) {
        // 1. Calculate the latest fuel, ETOs, and cumulative times
        if (typeof runFlightLogCalculations === 'function') {
            runFlightLogCalculations(); 
        }

        // 2. Incremental update check (Fast-path if only typing ATOs or fuel)
        const canIncrementalUpdate = !forceRedraw && 
            typeof waypointTableCache !== 'undefined' &&
            waypointTableCache.waypoints && 
            waypointTableCache.waypoints.length === waypoints.length &&
            waypointTableCache.alternateWaypoints &&
            waypointTableCache.alternateWaypoints.length === alternateWaypoints.length &&
            (Date.now() - waypointTableCache.lastUpdate) < 1000;
        
        if (canIncrementalUpdate) {
            if (typeof updateFlighLogTablesIncremental === 'function') updateFlighLogTablesIncremental();
            if (typeof updateFlighLogTablesIncremental === 'function') updateFlighLogTablesIncremental();
            return;
        }

        // 3. Full DOM Render Helper
        const fillTable = (list, tableId, prefix) => {
            const tb = document.getElementById(tableId); 
            if (!tb) return;
            
            if (!list || list.length === 0) {
                tb.innerHTML = '<tr><td colspan="14" style="text-align:center;color:gray;padding:20px">No waypoints found</td></tr>';
                return;
            }

            let rowsHtml = '';
            list.forEach((wp, index) => {
                rowsHtml += createWaypointRowHtml(wp, index, prefix);
            });
            
            tb.innerHTML = rowsHtml;
        };
        
        // Populate Main Flight Log (prefix 'o') and Alternates Log (prefix 'a')
        fillTable(waypoints, 'ofp-tbody', 'o'); 
        fillTable(alternateWaypoints, 'altn-tbody', 'a');
    
        // 4. Cache DOM Element references for fast O(1) lookups during typing
        waypointATOCache = Array.from(document.querySelectorAll('[id^="o-a-"]'));
        alternateATOCache = Array.from(document.querySelectorAll('[id^="a-a-"]'));
        takeoffFuelInput = document.getElementById('o-f-0');
        waypointFuelCache = Array.from(document.querySelectorAll('[id^="o-f-"]'));
        
        waypointTableCache = {
            waypoints: Array.isArray(waypoints) ? [...waypoints] : [],
            alternateWaypoints: Array.isArray(alternateWaypoints) ? [...alternateWaypoints] : [],
            lastUpdate: Date.now()
        };
        
        // 5. Update cruise level for Journey Log if present
        if (typeof updateCruiseLevelForJourneyLog === 'function') {
            updateCruiseLevelForJourneyLog();
        }
    }

    function updateFlighLogTablesIncremental() {
        const update = (list, prefix) => {
            if (!list || list.length === 0) return;
            list.forEach((wp, i) => {
                const etoCell = document.getElementById(`${prefix}-eto-${i}`);
                if (etoCell) {
                    const newEto = wp.eto || "--";
                    if (etoCell.textContent !== newEto) etoCell.textContent = newEto;
                }

                const fuelCell = document.getElementById(`${prefix}-calcfuel-${i}`);
                if (fuelCell) {
                    const newFuel = wp.fuel ? String(Math.round(wp.fuel)) : "-";
                    if (fuelCell.textContent !== newFuel) fuelCell.textContent = newFuel;
                }
            });
        };

        update(waypoints, 'o');
        update(alternateWaypoints, 'a');
    }

    window.updateTakeoffTime = function(v) {
        try {
            const validated = validateTimeInputs(v, 'Takeoff Time');
            const newTime = validated.value;

            const ofpInput = el('ofp-atd-in');
            const jInput = el('j-off');

            if (ofpInput && ofpInput.value !== newTime) ofpInput.value = newTime;
            if (jInput && jInput.value !== newTime) jInput.value = newTime;

            if (typeof debouncedFullRecalc === 'function') debouncedFullRecalc();
        } catch (error) {
            alert(error.message);
            const current = el('ofp-atd-in')?.value || '';
            if (el('ofp-atd-in')) el('ofp-atd-in').value = current;
            if (el('j-off')) el('j-off').value = current;
        }
    };

    window.updateAlternateETOs = function() {
        if (!waypoints?.length || !alternateWaypoints?.length) return;

        const lastPrimaryIdx = waypoints.length - 1;
        const destWp = waypoints[lastPrimaryIdx];

        // Determine Base Time (Destination Arrival)
        let baseTimeStr = waypointATOCache[lastPrimaryIdx]?.value;
        if (!baseTimeStr && destWp.eto && destWp.eto.length === 4) {
            baseTimeStr = destWp.eto.substring(0, 2) + ":" + destWp.eto.substring(2, 4);
        }

        if (!baseTimeStr) return;

        // Fast integer math for time calculation
        const [bh, bm] = baseTimeStr.includes(':') 
            ? baseTimeStr.split(':').map(Number) 
            : [parseInt(baseTimeStr.substring(0, 2), 10), parseInt(baseTimeStr.substring(2, 4), 10)];

        const baseMinsFromMidnight = (bh * 60) + bm;
        const destMins = destWp.totalMins;

        // Calculate Alternate ETOs in memory
        alternateWaypoints.forEach((wp) => {
            let delta = wp.totalMins - destMins;
            if (delta < 0) delta = wp.totalMins; // Handle reset cases

            const targetMins = baseMinsFromMidnight + delta;
            const newH = Math.floor((targetMins / 60) % 24).toString().padStart(2, '0');
            const newM = Math.floor(targetMins % 60).toString().padStart(2, '0');

            wp.eto = newH + newM;
        });
    };

// ==========================================
// 6. PARSING
// ==========================================

    // Analyze OFP (parses PDF and populates waypoints etc.)
    async function runAnalysis(fileOrEvent, isAutoLoad = false) {
        const isBatchUpload = !isAutoLoad && document.getElementById('upload-progress-modal')?.style.display === 'block';
        let blob = null;

        if (fileOrEvent instanceof Blob) {
            blob = fileOrEvent;
        } else {
            const fileInput = document.getElementById('ofp-file-in');
            if (fileInput && fileInput.files.length > 0) {
                blob = fileInput.files[0];
                localStorage.removeItem('efb_log_state');
            }
        }
        if (!blob) return;

        window.ofpPdfBytes = await blob.arrayBuffer();
        window.originalFileName = blob.name || "Logged_OFP.pdf";
        renderPDFPreview(window.ofpPdfBytes).catch(console.error);

        if (!isAutoLoad && !isBatchUpload) {
            await prepareForManualUpload();
        }

        let parseResult;
        try {
            parseResult = await parsePDFData(window.ofpPdfBytes, isAutoLoad);
            window.ofpFullText = parseResult.fullText;
            window.ofpRequestNumber = parseResult.requestNumber;
            if (window.ofpRequestNumber) {
                const flightDateStr = (document.getElementById('view-date')?.innerText || '').trim();
                const flightNumber = (document.getElementById('view-flt')?.innerText || '').replace(/^KC/i, '');
                const depIcao = (document.getElementById('view-dep')?.innerText || '').trim().toUpperCase();
                fetchFlightIdFromRoster(flightDateStr, flightNumber, depIcao).then(id => {
                    if (id) window.currentExternalFlightId = id;
                });
            }
            const btn = document.getElementById('btn-send-tripinfo');
            if (btn) btn.style.display = 'block';
        } catch (error) {
            console.error('PDF parsing failed:', error);
            setOFPLoadedState(false);
            if (!isAutoLoad) {
                const fileInput = document.getElementById('ofp-file-in');
                if (fileInput) fileInput.value = '';
            }
            await logSecurityEvent('PDF_UPLOAD', {
                fileName: blob.name,
                fileSize: blob.size,
                fileType: blob.type,
                success: false,
                error: error.message
            }).catch(console.error);
            return;
        }

        if (!isAutoLoad) {
            const metadata = parseResult.metadata;
            const { flight, date } = metadata;
            const previouslyActiveId = localStorage.getItem('activeOFPId');
            const existingOFP = await findOFPByFlightAndDate(flight, date);

            try {
                let newlySavedId = null;
                if (existingOFP) {
                    await handleReplacement(existingOFP, blob, metadata, previouslyActiveId, isBatchUpload);
                    newlySavedId = existingOFP.id;
                } else {
                    await handleNewOFP(blob, metadata, isBatchUpload);
                    const freshlySaved = await findOFPByFlightAndDate(flight, date);
                    if (freshlySaved) newlySavedId = freshlySaved.id;
                }

                if (newlySavedId && !isBatchUpload) {
                    localStorage.setItem('activeOFPId', newlySavedId);
                    const summaryBtn = document.querySelector('.nav-btn[data-tab="summary"], .nav-btn[onclick*="summary"]');
                    if (summaryBtn) {
                        if (typeof window.showTab === 'function') window.showTab('summary', summaryBtn);
                        else summaryBtn.click();
                    }
                    showToast(`Activated: ${flight}`, 'success');
                    if (typeof updateUploadButtonVisibility === 'function') updateUploadButtonVisibility();
                }

            } catch (error) {
                console.error("Unexpected error during save:", error);
                const emergencyResult = await emergencySaveOFP(blob, metadata, existingOFP || null);
                
                if (emergencyResult.ofpsRecordCreated && !isBatchUpload) {
                    const emergencySaved = await findOFPByFlightAndDate(flight, date);
                    if (emergencySaved) localStorage.setItem('activeOFPId', emergencySaved.id);
                }

                let toastMessage = existingOFP ? "OFP replaced (emergency mode)" : "OFP saved (emergency mode)";
                if (!emergencyResult.pdfSaved) toastMessage += " – PDF not saved";
                if (!emergencyResult.ofpsRecordCreated) toastMessage += " – record not created";
                showToast(toastMessage, emergencyResult.ofpsRecordCreated ? 'warning' : 'error');
                setOFPLoadedState(true);
            }
        }

        if (!isAutoLoad && !isBatchUpload) {
            const activeId = localStorage.getItem('activeOFPId');
            if (activeId) {
                const userData = await loadOFPUserData(Number(activeId));
                if (userData) {
                    if (userData.userWaypoints && Array.isArray(userData.userWaypoints)) {
                        userData.userWaypoints.forEach((data, i) => {
                            if (i < waypoints.length) {
                                if (data.ato) safeSet(`o-a-${i}`, data.ato);
                                if (data.fuel) safeSet(`o-f-${i}`, data.fuel);
                                if (data.notes) safeSet(`o-n-${i}`, data.notes);
                                if (data.agl) safeSet(`o-agl-${i}`, data.agl);
                            }
                        });
                        if (typeof runFlightLogCalculations === 'function') runFlightLogCalculations();
                        if (typeof syncLastWaypoint === 'function') syncLastWaypoint();
                    }
                    if (userData.userInputs && typeof userData.userInputs === 'object') {
                        Object.keys(userData.userInputs).forEach(id => {
                            const val = userData.userInputs[id];
                            if (id === 'signature' || id === 'front-atis-drawing' || id === 'front-atc-drawing') return;
                            if (val !== undefined && val !== null) safeSet(id, val);
                        });
                    }
                }
            }
        }

        if (!isAutoLoad && !isBatchUpload && typeof renderFlightLogTables === 'function') {
            renderFlightLogTables(true);
        }

        try {
            await logSecurityEvent('PDF_UPLOAD', {
                fileName: blob.name,
                fileSize: blob.size,
                fileType: blob.type,
                success: true
            });
        } catch (logError) {
            console.error('Failed to log upload:', logError);
        }

        if (!isAutoLoad && typeof saveState === 'function') {
            saveState();
        }
    }

    async function parsePDFData(pdfBytes, isAutoLoad) {
        try {
            resetParsingState();
            const pdf = await pdfjsLib.getDocument(pdfBytes).promise;

            // Extract Page 1
            const { requestNumber, page1Lines } = await parsePage1(pdf);

            // Waypoints
            const extractedWaypoints = await parseAllWaypoints(pdf);
            waypoints = extractedWaypoints;

            // Collect full text nicely line-by-line for NOTAM/Weather parsers
            let allLines = [...page1Lines];
            for (let i = 2; i <= pdf.numPages; i++) {
                const page = await pdf.getPage(i);
                const lines = await getLinesFromPDFPage(page);
                allLines.push(...lines);

                // Detect cutoff
                if (i >= 4) {
                    const pageText = lines.join('\n');
                    const cutoff = detectCutoffPage(pageText, i);
                    if (cutoff !== null) window.cutoffPageIndex = cutoff;
                }
            }

            if (waypoints.length === 0) console.warn('No waypoints found in PDF');
            waypoints.forEach(wp => {
                wp.baseFuel = parseInt(wp.fob) || 0;
                wp.fuel = wp.baseFuel;
            });
            if (typeof processWaypointsList === 'function') processWaypointsList();

            let { flight, date, dep, dest, tripTime, maxSR } = extractMetadataFromUI();

            // Filename metadata fallback
            if (!flight || flight === "N/A" || flight === "Unknown") {
                if (window.originalFileName) {
                    const match = window.originalFileName.match(/^([A-Za-z0-9]+)_(\d{4}-?\d{2}-?\d{2})/);
                    if (match) {
                        flight = match[1];
                        let rawDate = match[2];
                        if (rawDate.length === 8 && !rawDate.includes('-')) {
                            rawDate = `${rawDate.substring(0,4)}-${rawDate.substring(4,6)}-${rawDate.substring(6,8)}`;
                        }
                        date = rawDate;
                        if (document.getElementById('view-flt')) document.getElementById('view-flt').innerText = flight;
                        if (document.getElementById('view-date')) document.getElementById('view-date').innerText = date;
                    }
                }
            }

            const metadata = {
                flight,
                date,
                departure: dep || 'TBA',
                destination: dest || 'TBA',
                tripTime: tripTime || '',
                maxSR: maxSR || '',
                requestNumber: requestNumber || ''
            };

            updateUIAfterParsing();

            return {
                success: true,
                metadata,
                tripTime,
                maxSR,
                requestNumber,
                fullText: allLines.join('\n') // Preserves compatibility with NOTAM/WX
            };

        } catch (error) {
            console.error('Error in parsePDFData:', error);
            throw error;
        }
    }

    function parsePageOne(lines) {
        try {
            let foundFlight = false;

            for (let i = 0; i < lines.length; i++) {
                // Strip invisible PDF formatting characters (Zero-width spaces, BOMs) that break Regex
                const line = lines[i].replace(/[\u200B-\u200D\uFEFF]/g, '').trim();
                
                // Fast-check: Does this line contain a Date and two ICAO airport codes?
                if (/\d{2}\/\d{2}\/\d{2}/.test(line) && /[A-Z]{4}\s+[A-Z]{4}/.test(line)) {
                    
                    // Split the line into tokens by ANY whitespace boundary
                    const tokens = line.split(/\s+/);
                    
                    // Find the exact index of the Date to use as our anchor pivot
                    const dateIdx = tokens.findIndex(t => /^\d{2}\/\d{2}\/\d{2}$/.test(t));
                    
                    if (dateIdx >= 2) {
                        const flt = tokens[dateIdx - 2];
                        const reg = tokens[dateIdx - 1];
                        const date = tokens[dateIdx];
                        const dep = tokens[dateIdx + 1];
                        const dest = tokens[dateIdx + 2];
                        const ci = tokens[dateIdx + 3];
                        const stdRaw = tokens[dateIdx + 4];
                        const etdRaw = tokens[dateIdx + 5];
                        const staRaw = tokens[dateIdx + 6];
                        const etaRaw = tokens[dateIdx + 7];
                        
                        // Smart Alternate Extraction (Grabs any remaining 4-letter codes)
                        const remainingTokens = tokens.slice(dateIdx + 8);
                        const altApts = remainingTokens.filter(t => /^[A-Z]{4}$/.test(t));
                        
                        const altn = altApts[0] || '';
                        const era = altApts[1] || '';
                        const altn2 = altApts[2] || '';

                        const formatTime = (t) => (t && /^\d{4}$/.test(t)) ? t.substring(0,2) + ":" + t.substring(2,4) : "-";

                        safeText('view-flt', flt); 
                        safeText('view-reg', reg); 
                        safeText('view-date', date);
                        safeText('view-dep', dep); 
                        safeText('view-dest', dest); 
                        safeText('view-ci', ci);
                        safeText('view-std-text', formatTime(stdRaw));
                        safeText('view-etd-text', formatTime(etdRaw));
                        safeText('view-sta-text', formatTime(staRaw));
                        safeText('view-eta-text', formatTime(etaRaw));
                        safeText('view-altn', altn);
                        safeText('view-era-text', era);
                        safeText('view-altn2', altn2);
                        
                        safeSet('j-flt', flt);
                        safeSet('j-reg', reg);
                        safeSet('j-date', date);
                        safeSet('j-dep', dep);
                        safeSet('j-dest', dest);
                        safeSet('j-altn', altn);
                        
                        if (era && document.getElementById('j-era')) document.getElementById('j-era').value = era;
                        if (altn2 && document.getElementById('j-altn2')) document.getElementById('j-altn2').value = altn2;
                        if (!document.getElementById('j-std')?.value) safeSet('j-std', formatTime(stdRaw));

                        foundFlight = true;
                        break;
                    }
                }
            }
            
            // Extreme Fallback (In case PDF.js completely merged the spaces e.g. "UACCUAAA")
            if (!foundFlight) {
                console.warn("Token-Pivot parser failed, attempting strict Regex fallback...");
                const fallbackRegex = /([A-Z0-9]{3,8})\s+([A-Z0-9-]{3,8})\s+(\d{2}\/\d{2}\/\d{2})\s+([A-Z]{4})\s*([A-Z]{4})\s+(\S+)\s+(\d{4})\s+(\d{4})\s+(\d{4})\s+(\d{4})(?:\s+([A-Z]{4}))?/;
                
                for (let i = 0; i < lines.length; i++) {
                    const match = lines[i].replace(/[\u200B-\u200D\uFEFF]/g, '').match(fallbackRegex);
                    if (match) {
                        const [, flt, reg, date, dep, dest, ci, stdRaw, etdRaw, staRaw, etaRaw, altn] = match;
                        const formatTime = (t) => (t && /^\d{4}$/.test(t)) ? t.substring(0,2) + ":" + t.substring(2,4) : "-";
                        
                        safeText('view-flt', flt); safeText('view-reg', reg); safeText('view-date', date);
                        safeText('view-dep', dep); safeText('view-dest', dest); safeText('view-ci', ci);
                        safeText('view-std-text', formatTime(stdRaw)); safeText('view-etd-text', formatTime(etdRaw));
                        safeText('view-sta-text', formatTime(staRaw)); safeText('view-eta-text', formatTime(etaRaw));
                        safeText('view-altn', altn || '');
                        
                        safeSet('j-flt', flt); safeSet('j-reg', reg); safeSet('j-date', date);
                        safeSet('j-dep', dep); safeSet('j-dest', dest); safeSet('j-altn', altn || '');
                        if (!document.getElementById('j-std')?.value) safeSet('j-std', formatTime(stdRaw));

                        foundFlight = true;
                        break;
                    }
                }
            }

            if (!foundFlight) {
                throw new Error('Could not parse flight information from OFP. Layout unrecognized.');
            }

            if (typeof extractAdditionalFlightInfo === 'function') extractAdditionalFlightInfo(lines);
            if (typeof extractRoutes === 'function') extractRoutes(lines);
            if (typeof extractFuelData === 'function') extractFuelData(lines);
            if (typeof extractWeights === 'function') extractWeights(lines);
            
            return true;
            
        } catch (error) {
            console.error('Error in parsePageOne:', error);
            ['view-flt', 'view-reg', 'view-date', 'view-dep', 'view-dest', 'view-altn', 'view-std-text', 'view-sta-text', 'view-ci', 'view-era-text', 'view-altn2'].forEach(id => safeText(id, '-'));
            if (typeof setOFPLoadedState === 'function') setOFPLoadedState(false);
            throw error; 
        }
    }

    async function parsePage1(pdf) {
        const page = await pdf.getPage(1);
        const lines = await getLinesFromPDFPage(page);
        
        // Extract raw coordinates for PDF mapping
        const content = await page.getTextContent();
        if (typeof extractMainPageCoordinates === 'function') {
            extractMainPageCoordinates(content.items);
        }

        try {
            parsePageOne(lines);
        } catch (parseError) {
            console.warn('Failed to parse page 1 components:', parseError);
            if (typeof setOFPLoadedState === 'function') setOFPLoadedState(false);
            throw parseError;
        }

        const textContent = lines.join('\n');
        let requestNumber = '';
        if (typeof extractRequestNumber === 'function') {
            requestNumber = extractRequestNumber(textContent);
        }
        
        return { requestNumber, page1Lines: lines, textContent };
    }

    function parseTimeString(timeStr) {
        if(!timeStr) return 0;
        
        // Handle "HHMM" format (no colon)
        if (timeStr.length === 4 && /^\d{4}$/.test(timeStr)) {
            const h = parseInt(timeStr.substring(0, 2)) || 0;
            const m = parseInt(timeStr.substring(2, 4)) || 0;
            return h * 60 + m;
        }
        
        // Handle "HH:MM" format
        if (timeStr.includes(':')) {
            const [hStr, mStr] = timeStr.split(':');
            const h = parseInt(hStr) || 0;
            const m = parseInt(mStr) || 0;
            return h * 60 + m;
        }
        
        // Handle "H.M" or "H:MM" formats
        const separator = timeStr.includes(':') ? ':' : '.';
        const [hStr, mStr] = timeStr.split(separator);
        let h = parseInt(hStr) || 0;
        let m = parseInt(mStr) || 0;
        
        if(mStr && mStr.length === 1 && separator === '.') m *= 10; 
        return h * 60 + m;
    }
    
    async function parseWaypoints(page, pageNum) {
        const textContent = await page.getTextContent();
        const rows = typeof buildRows === 'function' 
            ? buildRows(textContent.items) 
            : []; // Fallback to your original buildRows builder
            
        if (!rows || rows.length === 0) return [];

        rows.sort((a, b) => b.y - a.y); 

        // 1. Locate the Table Header Y boundary
        let headerY = null;
        for (const row of rows) {
            const rowText = row.items.map(item => item.str).join(' ');
            if ((rowText.includes("TO") && rowText.includes("FUEL")) || 
                (rowText.includes("AWY") && rowText.includes("ETE")) ||
                (rowText.includes("FREQ") && rowText.includes("FL"))) {
                headerY = row.y; 
                break; 
            }
        }

        if (!headerY) return [];

        const waypoints = [];

        // 2. Parse Waypoint Rows
        for (let r = 0; r < rows.length; r++) {
            const row = rows[r];
            if (row.y >= headerY) continue;
            if (!row.items || row.items.length < 2) continue;

            let timeValue = null, fuelValue = null;

            // Search for Time and Fuel within the row's items
            for (const item of row.items) {
                const str = (item.str || '').trim();
                
                // Time regex matching (e.g. 01:23 or 01.23)
                if (/^\d{1,3}[\.:]\d{2}$/.test(str)) {
                    timeValue = str;
                }
                
                // Fuel regex matching (standalone numbers, avoiding FL references)
                if (/^\d{3,5}$/.test(str) && !str.includes('.') && !str.includes(':')) {
                    const num = parseInt(str, 10);
                    const fullRowStr = row.items.map(x => x.str).join(' ');
                    if (num >= 100 && num <= 99999 && !fullRowStr.includes('FL ')) {
                        fuelValue = str;
                    }
                }
            }

            if (timeValue && fuelValue) {
                let data = { 
                    name: "?", awy: "-", level: "-", track: "-", 
                    wind: "-", tas: "-", gs: "-", sr: "-" 
                };

                // ---- FIRST ROW: Waypoint Name, Airway, Level, etc. ----
                if (r > 0) {
                    const prevRow = rows[r - 1];
                    // Relaxed delta gap from 25 to 35 to prevent dropping rows on scaled PDFs
                    if (Math.abs(row.y - prevRow.y) < 35) {
                        const fullString = prevRow.items.map(x => x.str).join(' ').trim();
                        const parts = fullString.split(/\s+/);

                        if (parts.length > 0 && parts[0]) {
                            // Strip out stray non-alphanumeric artifacts except stars/dashes
                            data.name = parts[0].replace(/[^a-zA-Z0-9*-]/g, '') || parts[0];
                            if (parts[1]) data.awy = parts[1];
                            if (parts[2]) data.level = parts[2];
                            if (parts[3]) data.track = parts[3];
                            if (parts[4]) data.wind = parts[4];
                            if (parts[5]) data.tas = parts[5];
                            if (parts[6]) data.gs = parts[6];
                        }
                    }
                }

                // ---- SECOND ROW: Shear Rate (SR) extraction ----
                let sr = '-';
                for (let i = 0; i < row.items.length - 1; i++) {
                    const token = (row.items[i].str || '').trim();
                    const nextToken = (row.items[i + 1].str || '').trim();
                    if (/^\d{3}$/.test(token) && !token.includes('/') && 
                        /^\d{2}$/.test(nextToken) && !nextToken.includes('/')) {
                        sr = nextToken;
                        break;
                    }
                }

                // Combined 5-digit token fallback (e.g. "74702")
                if (sr === '-') {
                    for (let i = 0; i < row.items.length; i++) {
                        const token = (row.items[i].str || '').trim();
                        if (/^\d{5}$/.test(token)) {
                            const possibleSR = token.substring(3, 5);
                            if (/^\d{2}$/.test(possibleSR)) {
                                sr = possibleSR;
                                break;
                            }
                        }
                    }
                }

                // Spaced token fallback
                if (sr === '-') {
                    for (let i = 0; i < row.items.length; i++) {
                        const token = (row.items[i].str || '').trim();
                        const spaceIndex = token.indexOf(' ');
                        if (spaceIndex !== -1) {
                            const beforeSpace = token.substring(0, spaceIndex).trim();
                            const afterSpace = token.substring(spaceIndex + 1).trim();
                            if (/^[A-Z0-9]{3}$/.test(beforeSpace) && /^\d{2}$/.test(afterSpace)) {
                                sr = afterSpace;
                                break;
                            }
                        }
                    }
                }

                if (data.name !== "?") {
                    waypoints.push({
                        ...data,
                        totalMins: typeof parseTimeString === 'function' ? parseTimeString(timeValue) : 0,
                        eto: "",
                        fob: parseInt(fuelValue, 10) || 0,
                        page: pageNum - 1, 
                        y_anchor: row.y,
                        isTakeoff: false,
                        isAlternate: false,
                        rawTime: timeValue,
                        sr: sr
                    }); 
                }
            }
        }

        return waypoints;
    }

    async function parseAllWaypoints(pdf) {
        const allWaypoints = [];
        for (let i = 2; i <= pdf.numPages; i++) {
            try {
                const page = await pdf.getPage(i);
                const pageWaypoints = await parseWaypoints(page, i);
                if (pageWaypoints && pageWaypoints.length > 0) {
                    allWaypoints.push(...pageWaypoints);
                }
            } catch (e) {
                console.warn(`Error parsing waypoints on page ${i}:`, e);
            }
        }
        return allWaypoints;
    }

    function resetParsingState() {
        waypoints = [];
        alternateWaypoints = [];
        fuelData = [];
        blockFuelValue = 0;
        window.cutoffPageIndex = -1;
        frontCoords = {
            atis: null, atcLabel: null, altm1: null, stby: null,
            altm2: null, picBlockLabel: null, reasonLabel: null
        };
    }

    function detectCutoffPage(textContent, pageIndex) {
        const upper = textContent.toUpperCase();
        if (upper.includes("END OF ALTERNATE FLIGHT PLAN") ||
            (upper.includes("END") && upper.includes("FLIGHT") && upper.includes("PLAN")) ||
            (upper.includes("WEATHER") && upper.includes("CHART")) ||
            (upper.includes("NOTAM") && upper.includes("BRIEFING"))) {
            return pageIndex - 1; // page before this one
        }
        return null;
    }

    function cleanNOTAMText(text) {
        // Condense the 3 legacy regex passes into 1 smart sweep
        const match = text.match(/NOTAM\s*([A-Z]{4})/i) || 
                      text.match(/^[-–—\s]*([A-Z]{4})\b/) || 
                      text.match(/([A-Z]{4})$/);
                      
        if (match) {
            const airport = match[1].toUpperCase();
            // Dynamically rip the airport code out of the text, regardless of where it is
            const regexToRemove = new RegExp(`(?:NOTAM\\s*|^[-–—\\s]*|\\s*)${airport}(?:\\b|$)`, 'i');
            const cleaned = text.replace(regexToRemove, '').trim();
            return { airport, text: cleaned };
        }
        
        return { airport: 'Unknown', text };
    }
    
    window.analyzeNotamsAndWeather = function() {
        const resultsDiv = document.getElementById('notam-results');
        if (!resultsDiv) return;

        const fullText = window.ofpFullText;
        if (!fullText) {
            resultsDiv.innerHTML = '<div class="error">No OFP loaded or parsed. Please upload an OFP first.</div>';
            return;
        }

        // Get flight times and date
        const flightDateStr = (document.getElementById('view-date')?.innerText || '').trim();
        const etdStr = (document.getElementById('view-etd-text')?.innerText || '').trim();
        const etaStr = (document.getElementById('view-eta-text')?.innerText || '').trim();

        if (!flightDateStr || !etdStr || !etaStr) {
            resultsDiv.innerHTML = '<div class="error">Flight date or times not available. Please ensure OFP is fully parsed.</div>';
            return;
        }

        // Parse flight date (format "DD/MM/YY")
        const [day, month, year] = flightDateStr.split('/').map(Number);
        const flightDate = new Date(Date.UTC(2000 + year, month - 1, day));
        const parseTime = (timeStr) => {
            const [h, m] = (timeStr || '').split(':').map(Number);
            return (isNaN(h) ? 0 : h) * 60 + (isNaN(m) ? 0 : m);
        };
        const etdMinutes = parseTime(etdStr);
        const etaMinutes = parseTime(etaStr);

        // Time windows in minutes since midnight UTC
        const depStart = etdMinutes;
        const depEnd = etdMinutes + 60;
        const arrStart = Math.max(0, etaMinutes - 60);
        const arrEnd = etaMinutes + 60;
        let otherStart = 0;
        let otherEnd = 1440;
        if (etaMinutes < etdMinutes) otherEnd += 1440;

        // Convert windows to UTC timestamps
        const getWindowTimes = (startMin, endMin) => {
            let start = Date.UTC(flightDate.getUTCFullYear(), flightDate.getUTCMonth(), flightDate.getUTCDate(),
                Math.floor(startMin / 60), startMin % 60);
            let end = Date.UTC(flightDate.getUTCFullYear(), flightDate.getUTCMonth(), flightDate.getUTCDate(),
                Math.floor(endMin / 60), endMin % 60);
            if (endMin >= 1440) end += 86400000;
            return { start, end };
        };

        const depWindow = getWindowTimes(depStart, depEnd);
        const arrWindow = getWindowTimes(arrStart, arrEnd);
        const otherWindow = getWindowTimes(otherStart, otherEnd);

        // Airport codes
        const depAirport = (document.getElementById('view-dep')?.innerText || '').trim().toUpperCase();
        const destAirport = (document.getElementById('view-dest')?.innerText || '').trim().toUpperCase();
        const altnAirport = (document.getElementById('view-altn')?.innerText || '').trim().toUpperCase();
        const altn2Airport = (document.getElementById('view-altn2')?.innerText || '').trim().toUpperCase();
        const eraAirport = (document.getElementById('view-era-text')?.innerText || '').trim().toUpperCase();
        const alternates = [altnAirport, altn2Airport, eraAirport].filter(code => code && /^[A-Z]{4}$/.test(code));
        const uniqueAlternates = [...new Set(alternates)];

        resultsDiv.innerHTML = '<div class="loading">Analyzing NOTAMs and weather...</div>';

        setTimeout(() => {
            try {
                // Helper functions for date parsing
                const parseNotamDateTime = (str, baseYear) => {
                    const match = str.match(/(\d{2})([A-Z]{3})(\d{2})(\d{2})/i);
                    if (!match) return null;
                    const d = parseInt(match[1], 10);
                    const monthStr = match[2].toUpperCase();
                    const hour = parseInt(match[3], 10);
                    const minute = parseInt(match[4], 10);
                    const months = { JAN:0, FEB:1, MAR:2, APR:3, MAY:4, JUN:5, JUL:6, AUG:7, SEP:8, OCT:9, NOV:10, DEC:11 };
                    const m = months[monthStr];
                    if (m === undefined) return null;

                    return { year: baseYear, month: m, day: d, hour, minute };
                };

                const getNotamValidity = (text) => {
                    const match = text.match(/(\d{2}[A-Z]{3}\d{4})\s*[-/]\s*(\d{2}[A-Z]{3}\d{4})/i);
                    if (!match) return null;
                    const startStr = match[1];
                    const endStr = match[2];

                    const startParsed = parseNotamDateTime(startStr, flightDate.getUTCFullYear());
                    const endParsed = parseNotamDateTime(endStr, flightDate.getUTCFullYear());
                    if (!startParsed || !endParsed) return null;

                    let start = new Date(Date.UTC(startParsed.year, startParsed.month, startParsed.day, startParsed.hour, startParsed.minute));
                    let end = new Date(Date.UTC(endParsed.year, endParsed.month, endParsed.day, endParsed.hour, endParsed.minute));

                    if (end < start) {
                        end.setUTCFullYear(end.getUTCFullYear() + 1);
                    }

                    if (end < flightDate) {
                        start.setUTCFullYear(start.getUTCFullYear() + 1);
                        end.setUTCFullYear(end.getUTCFullYear() + 1);
                    }

                    return { start, end };
                };

                // Extract NOTAMs and Weather
                const notams = typeof extractNOTAMs === 'function' ? extractNOTAMs(fullText) : [];
                const weather = typeof extractWeather === 'function' ? extractWeather(fullText) : [];

                // Store latest METAR for each airport
                const airportMetars = {};
                weather.forEach(report => {
                    const upper = report.toUpperCase();
                    if (upper.includes('METAR')) {
                        const match = report.match(/\bMETAR\s+([A-Z]{4})\b/i);
                        if (match) {
                            const apt = match[1].toUpperCase();
                            if (!airportMetars[apt]) {
                                airportMetars[apt] = report;
                            }
                        }
                    }
                });
                window.airportMetars = airportMetars;

                // Extract latest METAR for departure and destination
                let depMetar = '';
                let destMetar = '';
                weather.forEach(report => {
                    if (!depMetar && report.includes('METAR') && report.includes(depAirport)) {
                        depMetar = report;
                    }
                    if (!destMetar && report.includes('METAR') && report.includes(destAirport)) {
                        destMetar = report;
                    }
                });
                window.currentWeather = { dep: depMetar, dest: destMetar };

                // Extract runway info safely for all airports (Fixes un-scoped regex leaks)
                const airportRunways = {};
                const runwayRegex = /([A-Z]{4})(?:\s+[A-Z]{3})?\s+((?:RWY\d{2}[LRC]?\s+\d+M\s*)+)/gi;
                let rwyMatch;
                while ((rwyMatch = runwayRegex.exec(fullText)) !== null) {
                    const apt = rwyMatch[1].toUpperCase();
                    const runwayText = rwyMatch[2].trim().replace(/\s+/g, ' ');
                    airportRunways[apt] = runwayText;
                }
                window.airportRunways = airportRunways;

                // Generate alerts
                let alerts = typeof runRulesOnNOTAMsandWX === 'function' ? runRulesOnNOTAMsandWX(notams, weather) : [];
                if (!alerts) alerts = [];

                // Helper to parse weather validity
                const parseWeatherValidity = (report, baseDate) => {
                    let match = report.match(/TAF(?:\s+AMD)?\s+[A-Z]{4}\s+(\d{2})(\d{2})(\d{2})Z\s+(\d{2})(\d{2})\/(\d{2})(\d{2})/i);
                    if (match) {
                        const startDay = parseInt(match[4], 10);
                        const startHour = parseInt(match[5], 10);
                        const endDay = parseInt(match[6], 10);
                        const endHour = parseInt(match[7], 10);
                        const start = new Date(Date.UTC(baseDate.getUTCFullYear(), baseDate.getUTCMonth(), startDay, startHour, 0));
                        const end = new Date(Date.UTC(baseDate.getUTCFullYear(), baseDate.getUTCMonth(), endDay, endHour, 0));
                        if (start < baseDate) start.setUTCMonth(start.getUTCMonth() + 1);
                        if (end < baseDate) end.setUTCMonth(end.getUTCMonth() + 1);
                        return { start, end };
                    }
                    match = report.match(/(?:METAR|SPECI)\s+[A-Z]{4}\s+(\d{2})(\d{2})(\d{2})Z/i);
                    if (match) {
                        const day = parseInt(match[1], 10);
                        const hour = parseInt(match[2], 10);
                        const minute = parseInt(match[3], 10);
                        const obsTime = new Date(Date.UTC(baseDate.getUTCFullYear(), baseDate.getUTCMonth(), day, hour, minute));
                        const start = new Date(obsTime.getTime() - 60 * 60000);
                        const end = new Date(obsTime.getTime() + 60 * 60000);
                        return { start, end };
                    }
                    return null;
                };

                // Apply time filtering
                const filteredAlerts = [];
                alerts.forEach(alert => {
                    const airport = alert.airport ? alert.airport.toUpperCase() : '';
                    let include = true;
                    let validity = null;

                    if (alert.type && alert.type.includes('NOTAM')) {
                        validity = getNotamValidity(alert.message);
                    } else if (alert.type && alert.type.includes('Weather')) {
                        validity = parseWeatherValidity(alert.message, flightDate);
                    }

                    if (validity && validity.start && validity.end) {
                        const startTime = validity.start.getTime();
                        const endTime = validity.end.getTime();

                        let windowStart, windowEnd;
                        if (airport === depAirport) {
                            windowStart = depWindow.start;
                            windowEnd = depWindow.end;
                        } else if (airport === destAirport || uniqueAlternates.includes(airport)) {
                            windowStart = arrWindow.start;
                            windowEnd = arrWindow.end;
                        } else {
                            windowStart = otherWindow.start;
                            windowEnd = otherWindow.end;
                        }

                        if (endTime < windowStart || startTime > windowEnd) {
                            include = false;
                        }
                    }
                    if (include) filteredAlerts.push(alert);
                });

                // Fallback if all filtered out
                const finalAlerts = (filteredAlerts.length === 0 && alerts.length > 0) ? alerts : filteredAlerts;

                // Track airports with alerts
                const airportsWithAlerts = new Set();
                finalAlerts.forEach(a => {
                    if (a.airport && a.airport !== 'Unknown') {
                        airportsWithAlerts.add(a.airport.toUpperCase());
                    }
                });

                // Add placeholders for key airports with no alerts
                [depAirport, destAirport, ...uniqueAlternates].forEach(apt => {
                    if (apt && !airportsWithAlerts.has(apt)) {
                        finalAlerts.push({
                            severity: 'info',
                            type: 'INFO',
                            airport: apt,
                            message: 'No relevant WX/NOTAM to report.'
                        });
                        airportsWithAlerts.add(apt);
                    }
                });

                // Sort by priority and severity
                const getAirportRank = (airportCode) => {
                    if (!airportCode || airportCode === 'Unknown') return 4;
                    const code = airportCode.toUpperCase();
                    if (code === depAirport) return 0;
                    if (code === destAirport) return 1;
                    if (uniqueAlternates.includes(code)) return 2;
                    return 3;
                };

                // Sort by Airport Priority FIRST (DEP -> DEST -> ALTN -> OTHER), then Severity
                finalAlerts.sort((a, b) => {
                    // 1. Primary: Airport Rank
                    const rankA = getAirportRank(a.airport);
                    const rankB = getAirportRank(b.airport);
                    if (rankA !== rankB) return rankA - rankB;

                    // 2. Secondary: Severity
                    const severityOrder = { critical: 0, warning: 1, info: 2 };
                    const sevA = severityOrder[(a.severity || '').toLowerCase()] ?? 3;
                    const sevB = severityOrder[(b.severity || '').toLowerCase()] ?? 3;
                    if (sevA !== sevB) return sevA - sevB;

                    // 3. Tertiary: Type
                    return (a.type || '').localeCompare(b.type || '');
                });

                window.notamFullAlerts = finalAlerts.slice();

                // Render table safely
                if (typeof renderNotamsWXTable === 'function') {
                    renderNotamsWXTable(finalAlerts);
                }

            } catch (error) {
                console.error('Analysis error:', error);
                resultsDiv.innerHTML = `<div class="error">Analysis failed: ${error.message}</div>`;
            }
        }, 100);
    };

    function runRulesOnNOTAMsandWX(notams, weather) {
        const alerts = [];

        // Process NOTAMs
        notams.forEach(rawText => {
            const { airport, text: cleaned } = cleanNOTAMText(rawText);
            if (cleaned.length < 10) return;

            let matched = false;
            if (typeof FLIGHT_THREAT_DICTIONARY !== 'undefined' && FLIGHT_THREAT_DICTIONARY.notams) {
                FLIGHT_THREAT_DICTIONARY.notams.forEach(rule => {
                    if (rule.regex.test(cleaned)) {
                        alerts.push({
                            severity: rule.level,
                            type: rule.type, // Removed "NOTAM: " prefix
                            airport: airport,
                            message: cleaned.substring(0, 2000) + (cleaned.length > 2000 ? '...' : '')
                        });
                        matched = true;
                    }
                });
            }

            if (!matched) {
                alerts.push({
                    severity: 'info',
                    type: 'NOTAM',
                    airport: airport,
                    message: cleaned.substring(0, 2000) + (cleaned.length > 2000 ? '...' : '')
                });
            }
        });

        // Process WX (METAR / TAF / SPECI)
        weather.forEach(report => {
            let airportMatch = report.match(/\b(?:METAR|SPECI|TAF(?:\s+AMD)?)\s+([A-Z]{4})\b/i);
            if (!airportMatch) {
                airportMatch = report.match(/\b([A-Z]{4})\b/);
            }
            const airport = airportMatch ? airportMatch[1] : 'Unknown';
            
            if (typeof FLIGHT_THREAT_DICTIONARY !== 'undefined' && FLIGHT_THREAT_DICTIONARY.weather) {
                FLIGHT_THREAT_DICTIONARY.weather.forEach(rule => {
                    if (rule.regex.test(report)) {
                        alerts.push({
                            severity: rule.level,
                            type: rule.type, // Removed "Weather: " prefix (e.g. outputs "THUNDERSTORM")
                            airport: airport,
                            message: report.substring(0, 2000) + (report.length > 2000 ? '...' : '')
                        });
                    }
                });
            }
        });

        return alerts;
    }

// ==========================================
// 7. UI RENDERING
// ==========================================

    function showToast(message, type = 'success') {
        const toast = document.createElement('div');
        const bgColors = {
            'error': 'var(--error)',
            'info': 'var(--accent)',
            'success': 'var(--success)'
        };
        
        // Use GPU-accelerated transforms instead of expensive top/left animations
        toast.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: ${bgColors[type] || bgColors['success']};
            color: white;
            padding: 15px 20px;
            border-radius: 10px;
            z-index: 10000;
            box-shadow: 0 5px 15px rgba(0,0,0,0.2);
            transition: opacity 0.3s ease, transform 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275);
            opacity: 0;
            transform: translateY(-20px) scale(0.95);
            pointer-events: none;
        `;
        
        toast.textContent = message;
        document.body.appendChild(toast);
        
        // Trigger GPU render next frame
        requestAnimationFrame(() => {
            toast.style.opacity = '1';
            toast.style.transform = 'translateY(0) scale(1)';
        });
        
        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(-20px) scale(0.95)';
            setTimeout(() => toast.remove(), 300); // Wait for transition to finish
        }, 3000);
    }

    function showUpdateModal(version, releaseData, onReload) {
        createModal({
            title: 'Update Available',
            showVersion: version,
            message: releaseData.title,
            listItems: releaseData.notes,
            confirmText: 'Reload Now',
            cancelText: 'Later',
            icon: '🚀',
            type: 'info',
            onConfirm: onReload
        });
    }

    // ── HELPER: MANAGE LOADING MODALS VIA CREATEMODAL ──
    function showModalLoader(title, statusText) {
        hideModalLoader();

        if (typeof createModal === 'function') {
            createModal({
                title: title || 'Loading',
                icon: '⏳',
                type: 'info',
                compact: true,
                bodyHTML: `
                    <div style="display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 14px; padding: 15px 0;">
                        <div style="width: 36px; height: 36px; border: 3px solid rgba(255,255,255,0.15); border-top-color: var(--accent, #007aff); border-radius: 50%; animation: efbSpin 0.8s linear infinite;"></div>
                        <div style="font-size: 14px; font-weight: 500; color: var(--text, #ffffff); text-align: center;">${statusText || 'Please wait...'}</div>
                    </div>
                    <style>@keyframes efbSpin { 100% { transform: rotate(360deg); } }</style>
                `
            });

            // Tag and hide the confirm/cancel button container so user cannot click OK during loading
            const dialog = document.body.lastElementChild;
            if (dialog) {
                dialog.setAttribute('data-efb-loader', 'true');
                const btnContainer = dialog.querySelector('#modal-confirm')?.parentElement;
                if (btnContainer) btnContainer.style.display = 'none';
            }
        }
    }

    function hideModalLoader() {
        const loaders = document.querySelectorAll('[data-efb-loader="true"]');
        loaders.forEach(el => el.remove());
    }

    // Unified Modal Builder (Optimized layout rendering)
    function createModal(options, legacyMessage = '', legacyConfirm = 'OK', legacyCancel = null) {
        let opts = {};
        if (typeof options === 'string') {
            // Handled legacy positional calls: createModal("Title", "Message", "ConfirmText", "CancelText")
            opts = {
                title: options,
                message: legacyMessage,
                confirmText: legacyConfirm,
                cancelText: legacyCancel
            };
        } else if (options && typeof options === 'object') {
            opts = options;
        }

        const {
            title = 'Notice',
            message = '',
            confirmText = 'OK',
            cancelText = null,
            onConfirm,
            onCancel,
            type = 'info',
            icon = '📋',
            showVersion = null,
            listItems = null,
            bodyHTML = '',
            centered = true,
            compact = false,
            maxWidth = null
        } = opts;

        return new Promise((resolve) => {
            const dialog = document.createElement('div');
            dialog.style.cssText = `position: fixed; inset: 0; background: rgba(0,0,0,0.8); display: flex; justify-content: center; align-items: center; z-index: 10001; backdrop-filter: blur(5px); animation: fadeIn 0.2s ease;`;

            const color = type === 'error' ? 'var(--error, #ff3b30)' : 'var(--accent, #007aff)';
            const align = centered ? 'text-align: center;' : 'text-align: left;';
            const width = maxWidth || (compact ? '400px' : '500px');

            const listHTML = (listItems && listItems.length) 
                ? `<div style="margin-bottom: 25px; max-height: 400px; overflow-y: auto; ${align}">
                    <ul style="list-style: none; padding: 0; margin: 0;">
                        ${listItems.map(item => `<li style="margin-bottom: 8px; color: var(--text);">${item}</li>`).join('')}
                    </ul>
                   </div>` 
                : '';

            dialog.innerHTML = `
                <div style="background: var(--panel, #1c1c1e); border-radius: 20px; padding: ${compact ? '15px' : '30px'}; max-width: ${width}; width: 90%; border: 2px solid ${color}; box-shadow: 0 20px 40px rgba(0,0,0,0.5); text-align: left;">
                    <div style="display: flex; align-items: center; gap: 15px; margin-bottom: 20px;">
                        <span style="font-size: 40px;">${icon}</span>
                        <div>
                            <h2 style="color: ${color}; margin: 0; font-size: 24px;">${title || 'Notice'}</h2>
                            ${showVersion ? `<p style="color: var(--dim, #8e8e93); margin: 5px 0 0 0;">Version ${showVersion}</p>` : ''}
                        </div>
                    </div>
                    ${message ? `<div style="color: var(--text, #ffffff); margin-bottom: 25px; line-height: 1.5; ${align}">${message}</div>` : ''}
                    ${listHTML}
                    ${bodyHTML ? `<div style="margin-bottom: 25px;">${bodyHTML}</div>` : ''}
                    <div style="display: flex; gap: 15px; margin-top: 25px;">
                        ${cancelText ? `<button id="modal-cancel" style="flex:1; padding:14px; background:var(--input, #2c2c2e); border:1px solid var(--border, #38383a); color:var(--text, #ffffff); border-radius:12px; font-weight:600; cursor:pointer;">${cancelText}</button>` : ''}
                        <button id="modal-confirm" style="flex:1; padding:14px; background:${color}; border:none; color:white; border-radius:12px; font-weight:800; cursor:pointer;">${confirmText}</button>
                    </div>
                </div>
            `;

            document.body.appendChild(dialog);

            const confirmBtn = dialog.querySelector('#modal-confirm');
            if (confirmBtn) {
                confirmBtn.onclick = () => { 
                    if (onConfirm) onConfirm(); 
                    dialog.remove(); 
                    resolve(true); 
                };
            }
            
            if (cancelText) {
                const cancelBtn = dialog.querySelector('#modal-cancel');
                if (cancelBtn) {
                    cancelBtn.onclick = () => { 
                        if (onCancel) onCancel(); 
                        dialog.remove(); 
                        resolve(false); 
                    };
                }
            }
        });
    }

    // Fast-path Overlay Manager
    async function updateUploadButtonVisibility() {
        const overlay = document.getElementById('upload-overlay');
        if (!overlay) return;

        const activeSection = document.querySelector('.tool-section.active');
        const activeTabId = activeSection ? activeSection.id.replace('section-', '') : '';
        const hiddenTabs = new Set(['journey', 'settings', 'assigned', 'add']);

        // Early exit: Hide overlay if an OFP is loaded or if on a system tab
        if (isOFPLoaded || hiddenTabs.has(activeTabId)) {
            overlay.classList.add('hidden');
            return;
        }

        // Check IndexedDB for saved OFPs
        try {
            const count = typeof getOFPCount === 'function' ? await getOFPCount() : 0;
            if (count > 0 && isOFPLoaded) {
                overlay.classList.add('hidden');
            } else {
                overlay.classList.remove('hidden');
            }
        } catch (e) {
            console.warn('Failed to check OFP count', e);
            overlay.classList.remove('hidden');
        }
    }

    // Safely neutralized to prevent destructive innerHTML overwrites of form panels
    async function updateEmptyStates() {
        await updateUploadButtonVisibility();
    }

    window.goToAssignedAndActivate = function() {
        const assignedBtn = document.querySelector('.nav-btn[data-tab="assigned"], .nav-btn[onclick*="assigned"]');
        if (assignedBtn) {
            typeof window.showTab === 'function' ? window.showTab('assigned', assignedBtn) : assignedBtn.click();
        }
    };

    // Optimized array allocation for coordinate grouping
    function buildRows(items) {
        const rows = {};
        for (let i = 0; i < items.length; i++) {
            const item = items[i];
            const y = Math.round(item.transform[5]);
            if (!rows[y]) rows[y] = [];
            rows[y].push(item);
        }
        
        return Object.keys(rows).map(y => ({
            y: parseFloat(y),
            items: rows[y].sort((a, b) => a.transform[4] - b.transform[4])
        }));
    }

    function setOFPLoadedState(loaded) {
        isOFPLoaded = loaded;
        updateUploadButtonVisibility();
        
        if (loaded) {
            const pdfContainer = document.getElementById('pdf-render-container');
            if (typeof pdfFallbackElement !== 'undefined' && pdfFallbackElement) {
                pdfFallbackElement.innerHTML = `No OFP uploaded yet`;
                pdfFallbackElement.style.display = 'flex';
            }
            if (pdfContainer) pdfContainer.style.display = 'block';
        }
    }

    window.toggleTheme = function() {
        const html = document.documentElement;
        const themeButton = document.querySelector('.theme-toggle');
        
        const isDark = html.getAttribute('data-theme') === 'dark';
        const newTheme = isDark ? 'light' : 'dark';
        
        html.setAttribute('data-theme', newTheme);
        localStorage.setItem('data-theme', newTheme);
        
        if (themeButton) {
            themeButton.textContent = isDark ? 'Night Mode' : 'Day Mode';
        }
    };

    // High-speed parallelized database rewrite
    async function renumberOFPOrders() {
        const db = await getDB();
        const tx = db.transaction("ofps", "readwrite");
        const store = tx.objectStore("ofps");

        // 1. Scan lightweight metadata first
        const ofpsLight = await new Promise((resolve, reject) => {
            const items = [];
            const req = store.openCursor();
            req.onsuccess = (e) => {
                const cursor = e.target.result;
                if (cursor) {
                    items.push({ id: cursor.value.id, order: cursor.value.order || 0 });
                    cursor.continue();
                } else {
                    resolve(items);
                }
            };
            req.onerror = () => reject(req.error);
        });

        // 2. Sort accurately
        ofpsLight.sort((a, b) => a.order - b.order);

        // 3. Process the heavy get/put operations concurrently 
        await Promise.all(ofpsLight.map((item, index) => {
            return new Promise((res, rej) => {
                const getReq = store.get(item.id);
                getReq.onsuccess = () => {
                    const ofp = getReq.result;
                    ofp.order = index + 1;
                    const putReq = store.put(ofp);
                    putReq.onsuccess = res;
                    putReq.onerror = rej;
                };
                getReq.onerror = rej;
            });
        }));

        await new Promise((resolve, reject) => {
            tx.oncomplete = resolve;
            tx.onerror = () => reject(tx.error);
        });
    }

    function renderFuelTable() {
        const tb = document.getElementById('fuel-tbody');
        if (!tb) return;
        
        if (!fuelData || fuelData.length === 0) {
            tb.innerHTML = '<tr><td colspan="4" style="text-align:center;">No Fuel Data</td></tr>';
            return;
        }

        const orderMap = new Map(["ALTN", "FINAL RESERVE", "MIN DIVERSION", "CONTINGENCY", "MIN ADDITIONAL", "TOTAL RESERVE", "TRIP", "ENDURANCE", "TAXI", "EXTRA", "TANKERING", "BLOCK FUEL"].map((name, i) => [name, i]));
        
        const sorted = fuelData.filter(i => i.name !== "MINIMUM BLOCK").sort((a, b) => {
            const ia = orderMap.has(a.name) ? orderMap.get(a.name) : 99;
            const ib = orderMap.has(b.name) ? orderMap.get(b.name) : 99;
            return ia - ib;
        });
        
        // Single DOM injection
        tb.innerHTML = sorted.map(i => `<tr><td>${sanitizeHTML(i.name)}</td><td>${sanitizeHTML(i.time)}</td><td>${sanitizeHTML(i.fuel)}</td><td>${sanitizeHTML(i.remarks)}</td></tr>`).join('');
    }

    function renderNotamsWXTable(alerts) {
        const container = document.getElementById('notam-results');
        if (!container) return;

        const runwaysMap = window.airportRunways || {};
        const metarsMap = window.airportMetars || {};

        if (!alerts || alerts.length === 0) {
            container.innerHTML = `
                <div class="airport-block">
                    <div class="alert-item info">
                        <span class="alert-message">No weather or NOTAM alerts to report.</span>
                    </div>
                </div>`;
            return;
        }

        // Preserve flight order: DEP -> DEST -> ALTN -> OTHER
        const grouped = new Map();
        alerts.forEach(alert => {
            const apt = (alert.airport || 'UNKNOWN').toUpperCase();
            if (!grouped.has(apt)) grouped.set(apt, []);
            grouped.get(apt).push(alert);
        });

        let html = '';

        for (const [apt, aptAlerts] of grouped.entries()) {
            const runway = runwaysMap[apt] || '';
            const metar = metarsMap[apt] || '';

            // Common pill style for Runway and METAR badges
            const pillStyle = `font-size: 13px; font-weight: normal; color: var(--text); background: var(--input); padding: 3px 10px; border-radius: 12px; border: 1px solid var(--border); display: inline-block;`;

            html += `
                <div class="airport-block">
                    <div class="airport-header" style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px;">
                        <span class="airport-code">${apt}</span>
                        ${runway ? `<span class="runway-info" style="${pillStyle}"><strong>RWY:</strong> ${runway}</span>` : ''}
                        ${metar ? `<span class="metar-info" style="${pillStyle}"><strong>METAR:</strong> ${metar}</span>` : ''}
                    </div>
                    <div class="alerts-list">
            `;

            aptAlerts.forEach(alert => {
                const severity = (alert.severity || 'info').toLowerCase();
                
                html += `
                    <div class="alert-item ${severity}">
                        <div class="alert-type">${alert.type || 'NOTAM'}</div>
                        <div class="alert-message">${alert.message}</div>
                    </div>
                `;
            });

            html += `
                    </div>
                </div>
            `;
        }

        container.innerHTML = html;
    }

    // Ultra-clean, reflow-optimized tab switcher
    window.showTab = window.showTab || function(id, btn) {
        // 1. Instantly swap active classes with a single DOM pass
        document.querySelectorAll('.tool-section.active, .nav-btn.active').forEach(el => el.classList.remove('active'));
        
        const targetSection = document.getElementById(`section-${id}`);
        if (targetSection) targetSection.classList.add('active');
        if (btn) btn.classList.add('active');
        
        // 2. Route specific logic
        switch(id) {

            case 'assigned':
                if (typeof loadAssignedFlights === 'function') loadAssignedFlights();
                break;

            case 'summary':
                const savedMode = document.body.getAttribute('data-atis-mode') || (typeof currentAtisInputMode !== 'undefined' ? currentAtisInputMode : 'typing');
                if (typeof applyInputMode === 'function') applyInputMode(savedMode);
                
                // Delay canvas init until container is fully visible
                setTimeout(() => {
                    if (savedMode === 'writing') {
                        if (typeof pads !== 'undefined') {
                            if (!pads.atis.pad && typeof initPad === 'function') initPad('atis');
                            if (!pads.atc.pad && typeof initPad === 'function') initPad('atc');
                            if (pads.atis.pad) pads.atis.pad.onEnd = () => typeof debouncedSave === 'function' && debouncedSave();
                            if (pads.atc.pad) pads.atc.pad.onEnd = () => typeof debouncedSave === 'function' && debouncedSave();
                        }
                    } else if (typeof pads !== 'undefined') {
                        if (pads.atis.pad) { pads.atis.pad.off(); pads.atis.pad = null; }
                        if (pads.atc.pad) { pads.atc.pad.off(); pads.atc.pad = null; }
                    }
                }, 100);
                break;

            case 'confirm':
                if (typeof validateOFPInputs === 'function') validateOFPInputs();
                setTimeout(() => {
                    if (typeof resizePad === 'function') resizePad('main');
                    if (typeof restorePadDrawing === 'function') restorePadDrawing('main', 'signature');
                    if (typeof updateEmptyStates === 'function') updateEmptyStates(); 
                }, 50);
                break;

            case 'flight-analysis':
                if (typeof analyzeNotamsAndWeather === 'function') analyzeNotamsAndWeather();
                break;
        }

        // 3. Final UI cleanup
        if (typeof updateUploadButtonVisibility === 'function') updateUploadButtonVisibility();
    };

// ==========================================
// 8. NAVIGATION MENU
// ==========================================

    function initializeTabNavigation() {
        const buttons = document.querySelectorAll('.nav-btn');
        
        buttons.forEach(button => {
            // High-speed native event router instead of regex parsing
            const tabId = button.dataset.tab || button.getAttribute('onclick')?.match(/showTab\('([^']+)'/)?.[1];
            
            if (tabId) {
                // Remove inline onclick to prevent double-firing
                button.removeAttribute('onclick');
                
                button.addEventListener('click', function(e) {
                    e.preventDefault();
                    if (typeof window.showTab === 'function') {
                        window.showTab(tabId, this);
                    }
                });
            }
        });
    }

    async function renderPDFPreview(pdfBytes) {
        const container = document.getElementById('pdf-render-container');
        const fallback = document.getElementById('pdf-fallback');
        
        if (!container || !pdfBytes) return;
        
        // --- MEMORY LEAK FIX ---
        // Explicitly clear old canvases to force garbage collection before destroying DOM
        const oldCanvases = container.querySelectorAll('canvas');
        oldCanvases.forEach(c => {
            c.width = 0; 
            c.height = 0;
        });
        container.innerHTML = '';
        container.style.display = 'none';

        if (fallback) {
            fallback.style.display = 'flex';
            fallback.innerHTML = `<span style="font-size:30px; margin-bottom:10px;">⏳</span><span>Loading PDF preview...</span>`;
        }
        
        try {
            const settings = JSON.parse(localStorage.getItem('efb_settings') || '{}');
            const pdfQuality = settings.pdfQuality || '1.0';

            const qualityMultipliers = { '0.8': 1.0, '1.0': 1.5, '1.5': 2.0, '2.0': 3.0 };
            const multiplier = qualityMultipliers[pdfQuality] || 1.5;

            const deviceScale = window.devicePixelRatio || 1;
            let scale = Math.max(Math.min(deviceScale * multiplier, 5.0), 1.0);

            const pdf = await pdfjsLib.getDocument(pdfBytes).promise;
            const totalPages = pdf.numPages;

            if (fallback) fallback.style.display = 'none';
            container.style.display = 'block';

            const progressDiv = document.createElement('div');
            progressDiv.style.cssText = `position: sticky; top: 0; background: var(--accent); color: white; padding: 10px; text-align: center; font-size: 14px; z-index: 100; border-radius: 5px; margin-bottom: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1);`;
            progressDiv.textContent = `Rendering page 1 of ${totalPages}...`;
            container.appendChild(progressDiv);

            const pagesWrapper = document.createElement('div');
            pagesWrapper.style.cssText = `display: flex; flex-direction: column; align-items: center; gap: 15px;`;
            container.appendChild(pagesWrapper);

            for (let pageNum = 1; pageNum <= totalPages; pageNum++) {
                try {
                    progressDiv.textContent = `Rendering page ${pageNum} of ${totalPages}...`;
                    
                    // Allow UI thread to breathe to prevent iPad freezing
                    await new Promise(resolve => requestAnimationFrame(resolve));

                    const page = await pdf.getPage(pageNum);
                    const viewport = page.getViewport({ scale });

                    const canvas = document.createElement('canvas');
                    const context = canvas.getContext('2d');
                    canvas.width = viewport.width;
                    canvas.height = viewport.height;
                    
                    canvas.style.cssText = `width: 100%; height: auto; margin-bottom: 5px; background: white; border-radius: 4px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); display: block;`;

                    const pageContainer = document.createElement('div');
                    pageContainer.style.cssText = `text-align: center; width: 100%;`;
                    
                    const pageLabel = document.createElement('div');
                    pageLabel.style.cssText = `font-size: 12px; color: #666; font-family: monospace; background: #f5f5f5; padding: 3px 10px; border-radius: 3px; display: inline-block; margin-bottom: 5px;`;
                    pageLabel.textContent = `Page ${pageNum}`;

                    pageContainer.appendChild(pageLabel);
                    pageContainer.appendChild(canvas);
                    pagesWrapper.appendChild(pageContainer);

                    await page.render({ canvasContext: context, viewport }).promise;
                } catch (pageError) {
                    console.warn(`Error rendering page ${pageNum}:`, pageError);
                    const errorDiv = document.createElement('div');
                    errorDiv.style.cssText = `background: #fff3cd; border: 1px solid #ffeaa7; padding: 15px; color: #856404; text-align: center; width: 100%; border-radius: 4px;`;
                    errorDiv.innerHTML = `<strong>Page ${pageNum}:</strong> Failed to render`;
                    pagesWrapper.appendChild(errorDiv);
                }
            }

            progressDiv.remove();

            const summary = document.createElement('div');
            summary.style.cssText = `text-align: center; color: var(--dim); font-size: 12px; padding: 15px; border-top: 1px solid var(--border); width: 100%; margin-top: 10px;`;
            const qualityLabels = { '0.8': 'Low', '1.0': 'Medium', '1.5': 'High', '2.0': 'Maximum' };
            summary.textContent = `Rendered ${totalPages} pages at ${qualityLabels[pdfQuality] || 'Medium'} Quality (${(scale * 100).toFixed(0)}% scale)`;
            pagesWrapper.appendChild(summary);

        } catch (error) {
            console.error("Critical error rendering PDF:", error);
            container.style.display = 'none';
            if (fallback) {
                fallback.style.display = 'flex';
                fallback.innerHTML = `
                    <div style="text-align: center;">
                        <span style="font-size:30px; margin-bottom:10px;">❌</span>
                        <h3 style="color: var(--error);">Rendering Failed</h3>
                        <p style="color: var(--dim); margin: 10px 0;">${error.message || 'Unable to process PDF'}</p>
                        <button onclick="retryPDFRender()" style="padding: 10px 20px; background: var(--accent); color: white; border: none; border-radius: 6px; cursor: pointer; margin-top: 10px;">Try Again</button>
                    </div>`;
            }
        }
    }

    window.retryPDFRender = async function() {
        if (window.ofpPdfBytes) {
            await renderPDFPreview(window.ofpPdfBytes);
        } else {
            showToast("No PDF loaded. Please upload an OFP first.", "error");
        }
    };

    function updateUIAfterParsing() {
        const val = blockFuelValue || 0;
        safeSet('view-pic-block', val); // Uses smart DOM logic
        
        if (typeof runFlightLogCalculations === 'function') runFlightLogCalculations();
        renderFuelTable();
        if (typeof renderFlightLogTables === 'function') renderFlightLogTables();
    }

// ==========================================
// 8. DRAWING PAD ENGINE
// ==========================================

    function attachPadOnEnd(pad, name) {
        if (!pad) return;

        pad.onEnd = () => {
            if (typeof debouncedSave === 'function') debouncedSave();
            if (name === 'main' && typeof validateOFPInputs === 'function') {
                validateOFPInputs();
            }
        };
    }

    function initPad(name) {
        const p = pads[name];
        if (!p) return;
        
        const canvas = document.getElementById(p.canvasId);
        if (!canvas) return;

        const container = canvas.parentElement || canvas.parentNode;
        if (!container) return;
        
        // Read client height or computed style height
        const rect = container.getBoundingClientRect();
        const containerWidth = rect.width || canvas.offsetWidth || 300;
        
        // Fallback to computed CSS height instead of default 150px
        const computedHeight = parseFloat(window.getComputedStyle(container).height);
        const containerHeight = rect.height || computedHeight || 120;

        if (containerWidth === 0 || containerHeight === 0) return;

        const ratio = Math.max(window.devicePixelRatio || 1, 1);

        // Set actual internal dimensions for Retina crispness
        canvas.width = Math.floor(containerWidth * ratio);
        canvas.height = Math.floor(containerHeight * ratio);
        
        // Fill 100% of parent box without pushing bounds
        canvas.style.width = '100%';
        canvas.style.height = '100%';

        const ctx = canvas.getContext('2d');
        ctx.scale(ratio, ratio);

        const penColor = window.getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#007aff';

        p.pad = new SignaturePad(canvas, {
            backgroundColor: 'rgba(0,0,0,0)',
            penColor: penColor,
            minWidth: 1,
            maxWidth: 3
        });

        attachPadOnEnd(p.pad, name);

        const saveKeys = {
            'main': 'signature',
            'atis': 'front-atis-drawing',
            'atc': 'front-atc-drawing'
        };
        
        if (saveKeys[name]) restorePadDrawing(name, saveKeys[name]);

        p.lastWidth = containerWidth;
        p.lastHeight = containerHeight;
        p.lastRatio = ratio;

        return p.pad;
    }

    function resizePad(name) {
        const p = pads[name];
        if (!p || !p.pad) return;
        
        const canvas = p.pad.canvas;
        const container = canvas ? canvas.parentElement : null;
        if (!canvas || !container) return;

        const rect = container.getBoundingClientRect();
        const containerWidth = rect.width;
        const computedHeight = parseFloat(window.getComputedStyle(container).height);
        const containerHeight = rect.height || computedHeight || 120;

        if (containerWidth === 0 || containerHeight === 0) return;

        const ratio = Math.max(window.devicePixelRatio || 1, 1);

        if (containerWidth === p.lastWidth && containerHeight === p.lastHeight && ratio === p.lastRatio) {
            return;
        }

        const currentData = p.pad.isEmpty() ? null : p.pad.toData();

        canvas.width = Math.floor(containerWidth * ratio);
        canvas.height = Math.floor(containerHeight * ratio);
        canvas.style.width = '100%';
        canvas.style.height = '100%';

        const ctx = canvas.getContext('2d');
        ctx.scale(ratio, ratio);

        const penColor = window.getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#007aff';
        p.pad.penColor = penColor;

        if (currentData) {
            p.pad.fromData(currentData);
        }

        p.lastWidth = containerWidth;
        p.lastHeight = containerHeight;
        p.lastRatio = ratio;
    }

    function resizeSignaturePad() {
        resizePad('main');
    }

    async function restorePadDrawing(padName, drawingKey) {
        const activeId = localStorage.getItem('activeOFPId');
        if (!activeId) return;

        try {
            // First check the database for the active flight
            const userData = typeof loadOFPUserData === 'function' ? await loadOFPUserData(Number(activeId)) : null;
            let data = userData?.userInputs?.[drawingKey];

            // If not found, check the temporary legacy fallback in LocalStorage
            if (!data) {
                const legacyMap = { 'front-atis-drawing': 'atis', 'front-atc-drawing': 'atc', 'signature': 'signature' };
                const backupKey = `drawing_backup_${activeId}_${legacyMap[drawingKey]}`;
                data = localStorage.getItem(backupKey);
            }

            // Only attempt to load valid, non-empty base64 PNGs
            if (!data || !data.startsWith('data:image/png;base64,') || data.length < 100) return;

            const pad = pads[padName]?.pad;
            if (!pad) {
                setTimeout(() => restorePadDrawing(padName, drawingKey), 100);
                return;
            }

            const canvas = pad.canvas;
            if (canvas.offsetWidth === 0 || canvas.offsetHeight === 0) {
                setTimeout(() => restorePadDrawing(padName, drawingKey), 200);
                return;
            }

            // Load drawing directly (REMOVED the recursive resizePad call here!)
            await pad.fromDataURL(data);
            
        } catch (e) {
            console.error(`Failed to restore ${drawingKey} to ${padName}:`, e);
        }
    }

    function clearPad(padName) {
        const pad = pads[padName]?.pad;
        if (!pad) return;
        
        pad.clear();
        
        if (padName === 'main' && typeof validateOFPInputs === 'function') {
            validateOFPInputs();
        }

        const activeId = localStorage.getItem('activeOFPId');
        if (activeId) {
            const legacyMap = { 'main': 'signature', 'atis': 'atis', 'atc': 'atc' };
            localStorage.removeItem(`drawing_backup_${activeId}_${legacyMap[padName]}`);
        }

        if (typeof debouncedSave === 'function') debouncedSave();
    }

    // Toggle UI between Text Inputs and Drawing Canvases
    function applyInputMode(mode) {
        if (mode === currentAtisInputMode) return;
        currentAtisInputMode = mode;

        const uiElements = {
            atis: { input: document.getElementById('front-atis'), canvas: document.getElementById('front-atis-canvas') },
            atc: { input: document.getElementById('front-atc'), canvas: document.getElementById('front-atc-canvas') }
        };

        if (mode === 'typing') {
            if (typeof debouncedSave === 'function') debouncedSave.cancel();
            if (typeof saveState === 'function') saveState();

            ['atis', 'atc'].forEach(key => {
                if (uiElements[key].input) uiElements[key].input.style.display = 'block';
                if (uiElements[key].canvas) uiElements[key].canvas.style.display = 'none';
                
                if (pads[key]?.pad) {
                    pads[key].pad.off();
                    pads[key].pad = null;
                }
            });

        } else { // 'writing' mode
            ['atis', 'atc'].forEach(key => {
                if (uiElements[key].input) uiElements[key].input.style.display = 'none';
                if (uiElements[key].canvas) uiElements[key].canvas.style.display = 'block';
            });

            requestAnimationFrame(() => {
                setTimeout(() => {
                    if (!pads.atis.pad) initPad('atis');
                    if (!pads.atc.pad) initPad('atc');
                }, 100);
            });
        }
        
        document.body.setAttribute('data-atis-mode', mode);
    }

// ==========================================
// 9. JOURNEY LOG TAB
// ==========================================

    async function renderJourneyLogTable() {
        const tbody = document.getElementById('journey-log-tbody');
        if (!tbody) return;
        
        try {
            const logs = await getAllJourneyLogs();
            if (!logs || logs.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:20px; color:var(--dim);">No finalized journey logs.</td></tr>';
                return;
            }
            
            tbody.innerHTML = logs.map(log => `
                <tr>
                    <td><strong>${sanitizeHTML(log.flight || '—')}</strong></td>
                    <td>${sanitizeHTML(log.date || '—')}</td>
                    <td>${log.legCount || '—'}</td>
                    <td>${log.finalizedAt ? new Date(log.finalizedAt).toLocaleString(undefined, {month:'short', day:'numeric', hour:'2-digit', minute:'2-digit'}) : '—'}</td>
                    <td style="white-space: nowrap;">
                        <button class="btn-icon download" onclick="downloadSavedJourneyLog(${log.id})" title="Download Log">⬇️</button>
                        <button class="btn-icon delete" onclick="deleteJourneyLog(${log.id})" title="Delete Log">🗑️</button>
                    </td>
                </tr>
            `).join('');
        } catch (error) {
            console.error("Failed to render journey logs:", error);
            tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:var(--error);">Error loading logs.</td></tr>';
        }
    }

    function updateFloatingButtonVisibility() {
        const floatingBtn = el('floating-upload-btn');
        const floatingGroup = el('floating-btn-group');
        if (!floatingBtn || !floatingGroup) return;
        
        const activeSection = document.querySelector('.tool-section.active');
        const isJourney = activeSection && activeSection.id === 'section-journey';
        
        // Collapse the logic: Hide if on Journey tab OR if OFP is loaded
        const action = (isJourney || isOFPLoaded) ? 'add' : 'remove';
        floatingBtn.classList[action]('hidden');
        floatingGroup.classList[action]('hidden');
    }

    function createWaypointRowHtml(wp, i, pre) {
        const timeInput = `<input type="time" id="${pre}-a-${i}" class="input" style="padding:8px" inputmode="numeric" pattern="[0-9]*">`;
        const actFuelInput = `<input type="number" id="${pre}-f-${i}" class="input" style="width:70px; padding:8px; background:rgba(255,255,255,0.05); border:1px solid var(--border); color:var(--text); text-align:center;">`;
        const actFlInput = `<input type="number" id="${pre}-agl-${i}" class="input" maxlength="3" style="width:50px;padding:8px;text-align:center;color:var(--accent)">`;
        const notesInput = `<input type="text" id="${pre}-n-${i}" class="input" style="padding:8px; width:100%" placeholder="...">`;

        return `<tr data-index="${i}" data-type="${pre}">
            <td style="font-weight:bold">${sanitizeHTML(wp.name)}</td>
            <td style="font-size:12px">${sanitizeHTML(wp.awy || "-")}</td>
            <td style="font-size:12px">${sanitizeHTML(wp.sr || "-")}</td> 
            <td style="font-size:12px; font-weight:bold; color:var(--text)">${sanitizeHTML(wp.level || "-")}</td>
            <td style="font-size:12px">${sanitizeHTML(wp.track || "-")}</td>
            <td style="font-size:12px">${sanitizeHTML(wp.wind || "-")}</td>
            <td style="font-size:12px">${sanitizeHTML(wp.tas || "-")}</td>
            <td style="font-size:12px">${sanitizeHTML(wp.gs || "-")}</td>
            <td>${notesInput}</td>
            <td id="${pre}-eto-${i}" class="eto-cell">${sanitizeHTML(wp.eto || "--")}</td>
            <td>${timeInput}</td>
            <td id="${pre}-calcfuel-${i}" class="fuel-cell">${wp.fuel ? Math.round(wp.fuel) : "-"}</td>
            <td>${actFuelInput}</td>
            <td>${actFlInput}</td>
        </tr>`;
    }

    window.renderJourneyList = function() {
        const tb = el('journey-list-body');
        if (!tb) return;

        if (!dailyLegs || dailyLegs.length === 0) {
            tb.innerHTML = '<tr><td colspan="4" style="text-align:center; padding: 15px; color: var(--dim);">No legs added.</td></tr>';
            return;
        }

        tb.innerHTML = dailyLegs.map((l, i) => {
            const canMoveUp = i > 0; 
            const canMoveDown = i < dailyLegs.length - 1;
            return `
            <tr>
                <td style="text-align:center; font-weight:bold;">${i + 1}</td>
                <td>${sanitizeHTML(l['j-flt'])}</td>
                <td>${sanitizeHTML(l['j-dep'])} - ${sanitizeHTML(l['j-dest'])}</td>
                <td style="white-space: nowrap; text-align: right;">
                    <button onclick="moveLeg(${i}, -1)" class="btn-icon" ${!canMoveUp ? 'disabled style="opacity:0.3"' : ''} title="Move Up">▲</button>
                    <button onclick="moveLeg(${i}, 1)" class="btn-icon" ${!canMoveDown ? 'disabled style="opacity:0.3"' : ''} title="Move Down">▼</button>
                    <button onclick="modifyLeg(${i})" class="btn-action modify" style="margin-left: 8px;">Edit</button>
                    <button onclick="removeLeg(${i})" class="btn-action delete" style="margin-left: 5px;">Delete</button>
                </td>
            </tr>`;
        }).join('');
    };

    function clearJourneyInputs(transferFuel = "") {
        ['j-out', 'j-off', 'j-on', 'j-in', 'j-night', 'j-to', 'j-ldg', 'j-ldg-type', 'j-ldg-detail',
         'j-uplift-w', 'j-uplift-vol', 'j-act-ramp', 'j-shut', 'j-slip', 'j-slip-2', 'j-adl', 
         'j-chl', 'j-inf', 'j-bag', 'j-cargo', 'j-mail', 'j-zfw', 'j-std', 'j-sta'].forEach(id => safeSet(id, ''));
        
        safeSet('j-init', transferFuel || '');
        
        ['j-flight','j-block'].forEach(id => safeSet(id, '00:00'));
        ['j-calc-ramp','j-burn','j-disc'].forEach(id => safeSet(id, '0'));
    }

window.addLeg = function() {
        const safeEl = id => typeof el === 'function' ? el(id) : document.getElementById(id);
        const safeToast = (msg, type) => {
            if (typeof showToast === 'function') showToast(msg, type);
            else if (type === 'error') alert(msg);
        };
        const parseTime = str => {
            if (typeof parseTimeString === 'function') return parseTimeString(str);
            if (typeof parseTimeStr === 'function') return parseTimeStr(str);
            if (!str || !str.includes(':')) return 0;
            const [h, m] = str.split(':').map(Number);
            return (isNaN(h) || isNaN(m)) ? 0 : (h * 60 + m);
        };
        const doSafeSet = (id, val) => {
            if (typeof safeSet === 'function') {
                safeSet(id, val);
            } else {
                const elem = safeEl(id);
                if (elem) elem.value = val ?? '';
            }
        };

        if (typeof dailyLegs === 'undefined' || !Array.isArray(dailyLegs)) {
            window.dailyLegs = [];
        }

        const dest = (safeEl('j-dest')?.value || '').trim();
        const dep = (safeEl('j-dep')?.value || '').trim();
        
        // FIX: The hidden Skyplan box has bad data (01:15), but the visible UI has the correct UTC time (08:40).
        // We prioritize the visible UI text first. We also removed the ATD (j-out) fallback entirely.
        const std = (safeEl('view-std-text')?.innerText || safeEl('j-std')?.value || '').trim();
        const flt = (safeEl('view-flt')?.innerText || safeEl('j-flt')?.value || '').trim();
        if (!dest || !dep) return safeToast("No legs to insert", "error");

        const maxAllowedLegs = parseInt(safeEl('j-template-rows')?.value || (typeof JOURNEY_CONFIG !== 'undefined' ? JOURNEY_CONFIG.maxLegs : null) || "4", 10);
        if (dailyLegs.length >= maxAllowedLegs) return safeToast(`Max ${maxAllowedLegs} legs allowed.`, "error");

        const form = safeEl('leg-input-form');
        if (form) form.style.setProperty("display", "none", "important");

        // 2. DUTY CALCULATION (ONLY FOR THE VERY FIRST LEG)
        if (dailyLegs.length === 0) {
            if (typeof calculateDutyValues === 'function') {
                
                const dutyValues = calculateDutyValues(std, flt, dep, dest) || {};
                
                // FORCE OVERWRITE: We removed the check. It will now overwrite whatever 
                // is in the boxes with the newly calculated values every single time.
                doSafeSet('j-duty-start', dutyValues.fc || "00:00");
                doSafeSet('j-cc-duty-start', dutyValues.cc || "00:00");
                doSafeSet('j-max-fdp', dutyValues.max || "00:00");
                
                if (typeof setCCMaxFDP === 'function') {
                    setCCMaxFDP(dutyValues.ccMax);
                }
            }
            
            // Set the global duty start time variable for other functions to use
            window.dutyStartTime = parseTime(safeEl('j-duty-start')?.value);
        }

        // 3. NIGHT BLOCK CALCULATION
        const offBlock = safeEl('j-out')?.value;
        const onBlock = safeEl('j-in')?.value;
        if (offBlock && onBlock && typeof calculateNightDuty === 'function') {
            const nightBlockTime = calculateNightDuty(parseTime(offBlock), parseTime(onBlock));
            doSafeSet('j-night-calc', nightBlockTime);
            if (!safeEl('j-night')?.value) doSafeSet('j-night', nightBlockTime);
        } else {
            doSafeSet('j-night-calc', '00:00');
        }

        // 4. COLLECT ALL DATA INTO THE ARRAY
        const d = {};
        const keysToSave = [
            'j-date', 'j-std', 'j-sta', 'j-flt', 'j-reg', 'j-dep', 'j-dest', 'j-altn', 'j-out', 'j-off', 'j-on', 'j-in', 
            'j-block', 'j-flight', 'j-night', 'j-to', 'j-ldg', 'j-ldg-type', 'j-flt-alt', 'j-ldg-detail', 'j-init', 
            'j-uplift-w', 'j-calc-ramp', 'j-act-ramp', 'j-shut', 'j-burn', 'j-uplift-vol', 'j-slip', 'j-slip-2', 'j-disc', 
            'j-adl', 'j-chl', 'j-inf', 'j-cargo', 'j-mail', 'j-bag', 'j-zfw',
            'view-date', 'view-reg', 'view-dep', 'view-arr', 'view-std-text', 'view-sta-text'
        ];

        keysToSave.forEach(k => {
            const e = safeEl(k);
            d[k] = e ? (e.tagName === 'INPUT' || e.tagName === 'SELECT' || e.tagName === 'TEXTAREA' ? e.value : (e.innerText || e.textContent)) : "";
        });

        // Map fallbacks
        d['view-date'] = d['view-date'] || d['j-date'];
        d['view-reg'] = d['view-reg'] || d['j-reg'];
        d['view-dep'] = d['view-dep'] || d['j-dep'];
        d['view-arr'] = d['view-arr'] || d['j-dest'];
        d['view-std-text'] = d['view-std-text'] || d['j-std'];
        d['view-sta-text'] = d['view-sta-text'] || d['j-sta'];

        d['j-date'] = d['j-date'] || d['view-date'];
        d['j-arr'] = d['j-arr'] || d['view-arr'] || d['j-dest'];
        d['j-atd'] = d['j-atd'] || d['j-off'] || d['j-out']; 
        d['j-sta'] = d['j-sta'] || d['view-sta-text']; 
        d.nightTime = d['j-night'] || "00:00"; 
        
        // Snapshot crew data for this specific sector
        d.crewData = (typeof window !== 'undefined' && Array.isArray(window.crewData)) 
            ? JSON.parse(JSON.stringify(window.crewData)) 
            : [];

        dailyLegs.push(d);
        
        // 5. CLEANUP & RECALCULATE FDP (Because sector count just went up)
        if (typeof recalcMaxFDP === 'function') requestAnimationFrame(recalcMaxFDP);
        if (typeof renderJourneyList === 'function') renderJourneyList();
        
        // Now clear the boxes for the next leg
        if (typeof clearJourneyInputs === 'function') clearJourneyInputs(d['j-shut']);
        ['j-dep', 'j-dest'].forEach(id => doSafeSet(id, ''));

        if (typeof validateOFPInputs === 'function') validateOFPInputs();
        if (typeof saveState === 'function') saveState();
    };  

    window.moveLeg = function(index, direction) {
        const newIndex = index + direction;
        if (newIndex < 0 || newIndex >= dailyLegs.length) return;

        // Swap array elements
        [dailyLegs[index], dailyLegs[newIndex]] = [dailyLegs[newIndex], dailyLegs[index]];

        // Recalculate duty if first leg changed
        if (index === 0 || newIndex === 0) {
            const firstLeg = dailyLegs[0];
            const newDutyValues = calculateDutyValues(firstLeg['j-std'], firstLeg['j-flt'], firstLeg['j-dep'], firstLeg['j-dest']);
            
            safeSet('j-duty-start', newDutyValues.fc);
            safeSet('j-cc-duty-start', newDutyValues.cc);
            safeSet('j-max-fdp', newDutyValues.max);
            setCCMaxFDP(newDutyValues.ccMax);
            
            dutyStartTime = parseTimeStr(newDutyValues.fc);
        }

        if (typeof recalcMaxFDP === 'function') recalcMaxFDP();
        renderJourneyList();
        saveState();
    };

    window.modifyLeg = function(index) {
        const leg = dailyLegs[index];
        if (!leg) return;

        Object.keys(leg).forEach(key => safeSet(key, leg[key]));

        dailyLegs.splice(index, 1);
        renderJourneyList();
        
        if (index === 0) {
            safeSet('j-duty-start', '00:00'); 
            dutyStartTime = null; 
        }

        const form = el('leg-input-form');
        if (form) {
            form.style.display = 'block';
            form.scrollIntoView({ behavior: 'smooth' });
        }
        showToast("Leg loaded for editing. Click '+ Add Leg' when finished.", "info");
    };

    window.removeLeg = function(i) {
        dailyLegs.splice(i, 1);
        
        if (dailyLegs.length === 0) { 
            ['j-duty-start', 'j-cc-duty-start', 'j-max-fdp'].forEach(id => safeSet(id, "00:00"));
            setCCMaxFDP("00:00");
            dutyStartTime = null;
            
            const form = el('leg-input-form');
            if (form) form.style.display = 'block';
        }
        
        renderJourneyList(); 
        saveState();
    };

    window.updateCruiseLevelForJourneyLog = function() {
        let finalLevel = "";
        
        // Default: Planned from OFP
        if (waypoints && waypoints.length > 0) {
            const cruiseWP = waypoints.find(w => /^\d{3}$/.test(w.level) && w.level !== "000");
            if (cruiseWP) finalLevel = "FL" + cruiseWP.level;
        }

        // O(1) Check Actual Levels via precise IDs instead of querySelectorAll
        let maxAct = 0;
        if (waypoints && waypoints.length > 0) {
            for (let i = 0; i < waypoints.length; i++) {
                const input = el(`o-agl-${i}`);
                if (input && input.value) {
                    const val = parseInt(input.value);
                    if (val > maxAct) maxAct = val;
                }
            }
        }

        if (maxAct > 0) finalLevel = "FL" + maxAct;
        safeSet('j-flt-alt', finalLevel);
    };

    window.syncLastWaypoint = function() {
        if (!waypoints || waypoints.length === 0) return;
        const lastIdx = waypoints.length - 1;
        const wp = waypoints[lastIdx];

        const lastATO = el(`o-a-${lastIdx}`)?.value;
        const currentETO = wp.eto ? (wp.eto.substring(0,2) + ":" + wp.eto.substring(2,4)) : "";
        
        const finalTime = lastATO || currentETO;
        if (finalTime) safeSet('j-on', finalTime);

        const lastFuel = el(`o-f-${lastIdx}`)?.value;
        const currentEFOB = Math.round(wp.fuel) || "";

        const finalFuel = lastFuel || currentEFOB;
        if (finalFuel) safeSet('j-shut', finalFuel);

        calculateTripTimeForJourneyLog(); 
        calculateFuelForJourneyLog();
    };

    async function loadBuiltInTemplate() {
        try {
            const response = await fetch(`./journey_log_template.pdf?v=${Date.now()}`, { cache: 'no-store' });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            return await response.arrayBuffer();
        } catch (error) {
            console.error("Failed to load built-in template:", error);
            if (typeof showToast === 'function') showToast("Could not load Journey Log template.", "error");
            return null;
        }
    }

    function findAnchor(textItems, searchText) {
        if (!textItems || !searchText) return null;
        const searchTarget = searchText.toLowerCase();
        const found = textItems.find(item => item.str && item.str.toLowerCase().includes(searchTarget));
        return found ? found.transform : null; // Returns [scaleX, skewX, skewY, scaleY, x, y]
    }

    function getUniqueDayCrew(legs) {
        const uniqueMap = new Map();

        const extractEmpId = m => String(
            m.EmployeeID || m.EmployeeId || m.employeeId || 
            m.StaffNo || m.StaffNumber || m.staffNo || 
            m.Code || m.code || m.Id || m.id || ''
        ).trim();

        const extractPos = m => String(
            m.Position || m.position || m.Rank || m.rank || m.Role || m.role || ''
        ).trim().toUpperCase();

        const extractName = m => {
            const fn = String(m.FirstName || m.firstName || m.Firstname || '').trim();
            const ln = String(m.LastName || m.lastName || m.Lastname || '').trim();
            return { fn, ln, fullUpper: `${fn.toUpperCase()}_${ln.toUpperCase()}` };
        };

        const processMember = (member) => {
            if (!member || typeof member !== 'object') return;

            const empId = extractEmpId(member);
            const { fn, ln, fullUpper } = extractName(member);
            const pos = extractPos(member);

            // Skip records with neither an ID nor a valid name
            if (!empId && !fn && !ln) return;

            // Primary key: EmployeeID (if available); Fallback: Full Name
            const key = empId ? `ID_${empId.toUpperCase()}` : `NAME_${fullUpper}`;

            if (!uniqueMap.has(key)) {
                uniqueMap.set(key, {
                    EmployeeID: empId,
                    FirstName: fn,
                    LastName: ln,
                    Position: pos
                });
            } else {
                const existing = uniqueMap.get(key);
                
                // Backfill missing Employee ID
                if (!existing.EmployeeID && empId) {
                    existing.EmployeeID = empId;
                }
                // Backfill missing names
                if (!existing.FirstName && fn) existing.FirstName = fn;
                if (!existing.LastName && ln) existing.LastName = ln;

                // Upgrade position: An active operating role takes priority over DHC/DEADHEAD
                if ((existing.Position === 'DHC' || existing.Position === 'DEADHEAD' || !existing.Position) && pos && pos !== 'DHC' && pos !== 'DEADHEAD') {
                    existing.Position = pos;
                }
            }
        };

        // 1. Process leg snapshots
        if (Array.isArray(legs)) {
            legs.forEach(leg => {
                const legCrew = Array.isArray(leg?.crewData) ? leg.crewData : (Array.isArray(leg?.crew) ? leg.crew : []);
                legCrew.forEach(processMember);
            });
        }

        // 2. Fallback to global crewData if leg snapshots were empty
        if (uniqueMap.size === 0 && typeof window !== 'undefined' && Array.isArray(window.crewData)) {
            window.crewData.forEach(processMember);
        }

        return Array.from(uniqueMap.values());
    }

    // Ensure global crewData exists
window.crewData = window.crewData || [];

window.openCrewPopup = async function() {
    const legs = (typeof dailyLegs !== 'undefined' && Array.isArray(dailyLegs)) ? dailyLegs : [];


    // ADD THIS GUARD
    if (legs.length === 0) {
        if (typeof showToast === 'function') {
            showToast("Please add at least one leg to calculate duty times.", "error");
        }
        return; 
    }
    const tbody = document.getElementById('crew-modal-body');
    const modal = document.getElementById('crew-modal');

    if (legs.length > 0) {
    const firstLeg = legs[0];
    const fcStart = document.getElementById('j-duty-start')?.value;
    const ccStart = document.getElementById('j-cc-duty-start')?.value;

    const needsRecalc = 
        (!fcStart || fcStart === "00:00") || 
        (!ccStart || ccStart === "00:00");

    if (needsRecalc && typeof calculateDutyValues === 'function') {
        // Use the same inputs as addLeg would
        const std = firstLeg['j-std'] || '';
        const flt = firstLeg['j-flt'] || '';
        const dep = firstLeg['j-dep'] || '';
        const dest = firstLeg['j-dest'] || firstLeg['j-arr'] || '';

        const dutyValues = calculateDutyValues(std, flt, dep, dest) || {};

        if (dutyValues.fc) safeSet('j-duty-start', dutyValues.fc);
        if (dutyValues.cc) safeSet('j-cc-duty-start', dutyValues.cc);
        if (dutyValues.max) safeSet('j-max-fdp', dutyValues.max);
        if (dutyValues.ccMax && typeof setCCMaxFDP === 'function') setCCMaxFDP(dutyValues.ccMax);
    }
}
    
    // Show the modal immediately with a loading message
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; padding: 20px;">Fetching crew from Skyplan...</td></tr>';
    modal.style.display = 'flex';

    // 1. FETCH CREW IF THEY ARE MISSING (Borrowed from your PDF generator)
    let activeCrewList = typeof getUniqueDayCrew === 'function' ? getUniqueDayCrew(legs) : (window.crewData || []);
    
    if (activeCrewList.length < 2) {
        try {
            const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken() : null;
            if (token) {
                const flightIdsToFetch = [];
                legs.forEach(leg => {
                    const id = leg.externalFlightId || leg.flightId || leg.skyplanFlightId || leg.ID || leg.id;
                    if (id && !flightIdsToFetch.includes(id)) flightIdsToFetch.push(id);
                });
                if (flightIdsToFetch.length === 0 && typeof window.currentExternalFlightId !== 'undefined' && window.currentExternalFlightId) {
                    flightIdsToFetch.push(window.currentExternalFlightId);
                }

                if (flightIdsToFetch.length > 0) {
                    const resp = await fetch('https://kcskyplanapi.airastana.com/api/v1/flights-crew-members', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                        body: JSON.stringify({ FlightIDs: flightIdsToFetch })
                    });

                    if (resp.ok) {
                        const data = await resp.json();
                        const allFetchedMembers = [];
                        (data.FlightsCrewMembers || []).forEach(fItem => {
                            if (Array.isArray(fItem.CrewMembers)) allFetchedMembers.push(...fItem.CrewMembers);
                        });
                        if (allFetchedMembers.length > 0) {
                            window.crewData = allFetchedMembers;
                        }
                    }
                }
            }
        } catch(e) {
            console.warn("Failed to fetch crew manifest:", e);
        }
    }

    // 2. BULLETPROOF TIME PARSER
    const safeParseTime = (str) => {
        if (!str || typeof str !== 'string') return 0;
        
        // PRIORITY 1: Force strict local parsing. 
        // If there is a colon, split it and do the math manually. 
        // This prevents global functions from injecting timezone bugs or returning 0.
        if (str.includes(':')) {
            const parts = str.split(':');
            const h = parseInt(parts[0], 10);
            const m = parseInt(parts[1], 10);
            if (!isNaN(h) && !isNaN(m)) {
                return (h * 60) + m;
            }
        }
        
        // PRIORITY 2: Fallbacks just in case
        if (typeof parseTimeStr === 'function') {
            const val = parseTimeStr(str);
            if (!isNaN(val)) return val;
        }
        return 0;
    };

    const safeMinsToTime = (mins) => {
        if (typeof minsToTime === 'function') return minsToTime(mins);
        const h = Math.floor(mins / 60).toString().padStart(2, '0');
        const m = (mins % 60).toString().padStart(2, '0');
        return `${h}:${m}`;
    };

    // 3. DO THE MATH
    const fcStartStr = document.getElementById('j-duty-start')?.value || "00:00";
    const ccStartStr = document.getElementById('j-cc-duty-start')?.value || fcStartStr;
    const fcStartMins = safeParseTime(fcStartStr);
    const ccStartMins = safeParseTime(ccStartStr);

    const fcMaxFdp = document.getElementById('j-max-fdp')?.value || "11:00";
    const ccMaxFdp = document.getElementById('j-cc-max-fdp-hidden')?.value || fcMaxFdp;

    // FIX: Grab the On-Blocks time from the LIVE screen first. If empty, fall back to the saved legs.
    let inTimeStr = document.getElementById('j-in')?.value;
    if (!inTimeStr && legs.length > 0) {
        inTimeStr = legs[legs.length - 1]['j-in'];
    }

    const getFDP = (startMins) => {
        if (!inTimeStr || String(inTimeStr).trim() === '') return "00:00";
        
        const onBlocksMins = safeParseTime(inTimeStr);
        if (onBlocksMins === 0 && inTimeStr !== "00:00") return "00:00"; 
        
        let diff = onBlocksMins - startMins;
        if (diff < 0) diff += 1440; // Crossed midnight
        return safeMinsToTime(diff);
    };

    const fcCalculatedDuty = getFDP(fcStartMins);
    const ccCalculatedDuty = getFDP(ccStartMins);

    // FIX: Grab Night Duty directly from the live screen as well!
    let totalNightStr = document.getElementById('j-night')?.value;
    if (!totalNightStr && legs.length > 0) {
        // Fall back to calculator if the box on screen is empty
        totalNightStr = typeof getNightDutyForCrew === 'function' ? getNightDutyForCrew(fcStartMins) : "00:00";
    }
    const fcCalculatedNight = totalNightStr || "00:00";
    const ccCalculatedNight = totalNightStr || "00:00";

    // 4. POPULATE THE UI
    tbody.innerHTML = ''; // Clear the loading message

    (window.crewData || []).forEach(crew => {
        const safeId = crew.EmployeeID || crew.id || "";
        const safePos = crew.Position || crew.pos || "";
        let safeName = crew.name || "";
        if (!safeName && crew.FirstName) safeName = `${crew.FirstName} ${crew.LastName || ""}`.trim();

        const posUpper = safePos.toUpperCase();
        const isFC = ['CP', 'FO', 'CAPT', 'F/O'].includes(posUpper);
        const isCC = !isFC; 
                     
        // Insert proper math durations
        const duty = crew.isManuallyEdited ? crew.dutyTime : (isCC ? ccCalculatedDuty : fcCalculatedDuty);
        const maxFdp = crew.isManuallyEdited ? crew.maxFdp : (isCC ? ccMaxFdp : fcMaxFdp);
        const night = crew.isManuallyEdited ? crew.nightTime : (isCC ? ccCalculatedNight : fcCalculatedNight);
        
        const status = crew.status || (posUpper === 'DHC' || posUpper === 'DEADHEAD' ? 'DHC' : 'OP');

        addCrewRowToUI(safeId, safePos, safeName, status, duty, night, maxFdp);
    });

    if (!window.crewData || window.crewData.length === 0) addNewCrewRow();
};

window.closeCrewPopup = function() {
    document.getElementById('crew-modal').style.display = 'none';
};

window.addCrewRowToUI = function(id, pos, name, status, duty, night, maxFdp) {
    const tbody = document.getElementById('crew-modal-body');
    const tr = document.createElement('tr');
    
    tr.innerHTML = `
        <td><input type="text" class="crew-input crew-id" value="${id}" placeholder="ID"></td>
        <td><input type="text" class="crew-input crew-pos" value="${pos}" placeholder="POS" style="width: 60px;"></td>
        <td><input type="text" class="crew-input crew-name" value="${name}" placeholder="Name"></td>
        <td>
            <select class="crew-input crew-status">
                <option value="OP" ${status === 'OP' ? 'selected' : ''}>OP</option>
                <option value="DHC" ${status === 'DHC' ? 'selected' : ''}>DHC</option>
            </select>
        </td>
        <td><input type="time" class="crew-input crew-duty" value="${duty}"></td>
        <td><input type="time" class="crew-input crew-night" value="${night}"></td>
        <td><input type="time" class="crew-input crew-maxfdp" value="${maxFdp}"></td>
        <td><button onclick="this.closest('tr').remove()" style="background: none; border: none; color: red; cursor: pointer; font-weight: bold;">X</button></td>
    `;
    tbody.appendChild(tr);
};

window.addNewCrewRow = function() {
    // Defaults for a blank manually added row
    addCrewRowToUI("", "", "", "DHC", "00:00", "00:00", "00:00");
};

window.saveCrewAndFinalize = function() {
    const rows = document.querySelectorAll('#crew-modal-body tr');
    let updatedCrewData = [];

    rows.forEach((row, index) => {
        const idInput = row.querySelector('.crew-id').value.trim();
        const nameInput = row.querySelector('.crew-name').value.trim();
        const posInput = row.querySelector('.crew-pos').value.trim();
        
        if (idInput || nameInput) {
            let originalCrew = window.crewData[index] || {};
            const nameParts = nameInput.split(' ');
            const fName = nameParts[0] || "";
            const lName = nameParts.slice(1).join(' ') || "";

            updatedCrewData.push({
                ...originalCrew,
                
                // Set a flag so the rest of the system knows this was verified by a human
                isManuallyEdited: true, 
                
                EmployeeID: idInput, id: idInput, ID: idInput,
                Position: posInput, pos: posInput, POS: posInput,
                FirstName: fName, LastName: lName, name: nameInput, Name: nameInput, fullName: nameInput, FullName: nameInput, crewName: nameInput,
                
                status: row.querySelector('.crew-status').value,
                dutyTime: row.querySelector('.crew-duty').value,
                nightTime: row.querySelector('.crew-night').value,
                maxFdp: row.querySelector('.crew-maxfdp').value
            });
        }
    });

    window.crewData = updatedCrewData;
    closeCrewPopup();

    if (typeof downloadJourneyLog === 'function') downloadJourneyLog('email');
};

window.downloadJourneyLog = async function(mode = 'download') {
        const safeEl = id => typeof el === 'function' ? el(id) : document.getElementById(id);
        const legs = (typeof dailyLegs !== 'undefined' && Array.isArray(dailyLegs)) ? dailyLegs : [];
        
        if (legs.length === 0) {
            if (typeof showToast === 'function') showToast("No legs to print.", "error");
            return;
        }

        try {
            if (typeof logSecurityEvent === 'function') {
                await logSecurityEvent('JOURNEY_LOG_GENERATE', { mode, legCount: legs.length });
            }

            if (typeof journeyLogTemplateBytes === 'undefined' || !journeyLogTemplateBytes || journeyLogTemplateBytes.byteLength === 0) {
                if (typeof loadBuiltInTemplate === 'function') {
                    journeyLogTemplateBytes = await loadBuiltInTemplate();
                }
                if (!journeyLogTemplateBytes) {
                    if (typeof isFinalizingJourneyLog !== 'undefined') isFinalizingJourneyLog = false;
                    return; 
                }
            }

            // 1. EXTRACT UNIQUE CREW MEMBERS ACROSS ALL SECTORS
            let activeCrewList = typeof getUniqueDayCrew === 'function' ? getUniqueDayCrew(legs) : [];

            // 2. SETUP PDF PARSER & CANVAS
            const loadingTask = pdfjsLib.getDocument({ data: journeyLogTemplateBytes });
            const textPdf = await loadingTask.promise;
            const textPage = await textPdf.getPage(1);
            const textContent = await textPage.getTextContent();
            const textItems = textContent.items;

            const pdfDoc = await PDFLib.PDFDocument.load(journeyLogTemplateBytes);
            const page = pdfDoc.getPages()[0];
            const font = await pdfDoc.embedFont(PDFLib.StandardFonts.HelveticaBold);
            
            const isIpadMode = document.getElementById('chk-ipad-mode')?.checked;
            if (!isIpadMode) page.setRotation(PDFLib.degrees(0));

            const templateRows = parseInt(document.getElementById('j-template-rows')?.value || "4");
            const journeyConfig = typeof JOURNEY_CONFIG !== 'undefined' ? JOURNEY_CONFIG : {};
            const rowGap = journeyConfig?.rowGap || 15; 
            const nameFontSize = journeyConfig?.fontSize || 8; 

            // Check if user set "Hide Crew Duty Data" in Settings
            let shouldHideDutyTimes = false;
            try {
                const settings = JSON.parse(localStorage.getItem('efb_settings') || '{}');
                shouldHideDutyTimes = settings.hideAllDuty === true;
            } catch (e) {
                shouldHideDutyTimes = false;
            }
            
            // 3. ONLINE FALLBACK FETCH
            if (activeCrewList.length < 2) {
                try {
                    const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken() : null;
                    if (token) {
                        const flightIdsToFetch = [];
                        legs.forEach(leg => {
                            const id = leg.externalFlightId || leg.flightId || leg.skyplanFlightId || leg.ID || leg.id;
                            if (id && !flightIdsToFetch.includes(id)) {
                                flightIdsToFetch.push(id);
                            }
                        });

                        if (flightIdsToFetch.length === 0 && typeof window.currentExternalFlightId !== 'undefined' && window.currentExternalFlightId) {
                            flightIdsToFetch.push(window.currentExternalFlightId);
                        }

                        if (flightIdsToFetch.length > 0) {
                            const resp = await fetch('https://kcskyplanapi.airastana.com/api/v1/flights-crew-members', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                                body: JSON.stringify({ FlightIDs: flightIdsToFetch })
                            });

                            if (resp.ok) {
                                const data = await resp.json();
                                const allFetchedMembers = [];

                                (data.FlightsCrewMembers || []).forEach(fItem => {
                                    if (Array.isArray(fItem.CrewMembers)) {
                                        allFetchedMembers.push(...fItem.CrewMembers);
                                    }
                                });

                                if (allFetchedMembers.length > 0) {
                                    window.crewData = allFetchedMembers;
                                    const refreshedCrew = typeof getUniqueDayCrew === 'function' ? getUniqueDayCrew(legs) : [];

                                    if (refreshedCrew.length >= 2) {
                                        activeCrewList = refreshedCrew;
                                    } else {
                                        const uniqueMap = new Map();
                                        allFetchedMembers.forEach(m => {
                                            const fn = (m.FirstName || '').trim().toUpperCase();
                                            const ln = (m.LastName || '').trim().toUpperCase();
                                            const pos = (m.Position || '').trim().toUpperCase();
                                            const key = `${fn}_${ln}_${pos}`;
                                            if (!uniqueMap.has(key)) {
                                                uniqueMap.set(key, {
                                                    EmployeeID: m.EmployeeID || m.EmployeeId || m.StaffNo || m.StaffNumber || m.Code || m.Id || '',
                                                    FirstName: (m.FirstName || '').trim(),
                                                    LastName: (m.LastName || '').trim(),
                                                    Position: pos
                                                });
                                            }
                                        });
                                        activeCrewList = Array.from(uniqueMap.values());
                                    }
                                }
                            }
                        }
                    }
                } catch(e) {
                    console.warn("Failed to fetch crew manifest fallback:", e);
                }
            }

            // 4. DRAW STATIC HEADERS
            const headerAnchor = findAnchor(textItems, "AIR ASTANA/FLY ARYSTAN");
            if (headerAnchor) {
                const now = new Date();
                const day = String(now.getDate()).padStart(2, '0');
                const month = String(now.getMonth() + 1).padStart(2, '0');
                const year = now.getFullYear();
                const hours = String(now.getHours()).padStart(2, '0');
                const mins = String(now.getMinutes()).padStart(2, '0');
                
                const currentDateTimeStr = `${day}/${month}/${year} ${hours}:${mins}`;

                page.drawText(currentDateTimeStr, { 
                    x: headerAnchor[4] + 140, 
                    y: headerAnchor[5], 
                    size: nameFontSize, 
                    font 
                });
            }

            // ── DRAW JOURNEY LOG NO. (MM-DD - [FLT] - 1) ──
            const jlAnchor = findAnchor(textItems, "Journey Log No./Задание на полет");
            if (jlAnchor) {
                const dateVal = (safeEl('j-date')?.value || (legs[0] ? legs[0]['j-date'] : '') || '').trim();
                
                const now = new Date();
                let month = String(now.getMonth() + 1).padStart(2, '0');
                let day = String(now.getDate()).padStart(2, '0');

                if (dateVal) {
                    const parts = dateVal.split(/[-/.]/);
                    if (parts.length === 3) {
                        if (parts[0].length === 4) {
                            month = parts[1].padStart(2, '0');
                            day = parts[2].padStart(2, '0');
                        } else if (parts[2].length === 4 || parts[2].length === 2) {
                            day = parts[0].padStart(2, '0');
                            month = parts[1].padStart(2, '0');
                        }
                    } else {
                        const d = new Date(dateVal);
                        if (!isNaN(d.getTime())) {
                            month = String(d.getMonth() + 1).padStart(2, '0');
                            day = String(d.getDate()).padStart(2, '0');
                        }
                    }
                }

                const rawFlt = safeEl('j-flt')?.value || safeEl('view-flt')?.innerText || (legs[0] ? legs[0]['j-flt'] : '') || '';
                const fltDigits = rawFlt.replace(/[^0-9]/g, '') || rawFlt.trim();

                const journeyLogNoStr = `${month}-${day} - ${fltDigits} - 1`;

                page.drawText(journeyLogNoStr, {
                    x: jlAnchor[4] + 160,
                    y: jlAnchor[5],
                    size: nameFontSize,
                    font
                });
            }

            const catAnchor = findAnchor(textItems, "L/T");
            if (catAnchor) page.drawText("75/125", { x: catAnchor[4] - 30, y: catAnchor[5], size: nameFontSize, font });

            // Captain name extraction
            let captainNameStr = '';
            const captObj = activeCrewList.find(m => ['CP', 'CAPT', 'PIC', 'P1'].includes(String(m.Position || '').toUpperCase()));
            if (captObj) {
                captainNameStr = `${captObj.FirstName || ''} ${captObj.LastName || ''}`.trim();
            }
            if (!captainNameStr) {
                captainNameStr = localStorage.getItem('efb_captain_name') || '';
            }

            if (captainNameStr) {
                const capAnchor = findAnchor(textItems, "Captain/KBC:");
                if (capAnchor) {
                    page.drawText(captainNameStr.toUpperCase(), { x: capAnchor[4] + 65, y: capAnchor[5], size: nameFontSize, font });
                }
            }

            // 5. DRAW DYNAMIC HEADERS & LEGS
            const headerDrop = 16; 
            const drawLegData = (anchor, shiftX, keys, baselineY) => {
                if (!anchor) return;
                const colX = anchor[4] + shiftX;
                const baseY = baselineY ?? (anchor[5] - headerDrop);

                legs.forEach((leg, idx) => {
                    if (idx >= templateRows) return;
                    
                    let val = keys.map(k => leg[k]).find(v => v !== undefined && v !== null && v !== "");
                    
                    if (!val && idx === 0) {
                        for (const key of keys) {
                            const domEl = document.getElementById(key);
                            if (domEl) {
                                val = domEl.value || domEl.textContent;
                                if (val) break;
                            }
                        }
                    }

                    if (val && String(val).trim() !== "") {
                        page.drawText(String(val).trim().toUpperCase(), { 
                            x: colX, 
                            y: baseY - (idx * rowGap), 
                            size: nameFontSize, 
                            font 
                        });
                    }
                });
            };

            const stdAnchor = findAnchor(textItems, 'STD');
            const atdAnchor = findAnchor(textItems, 'ATD');
            let staAnchor = null;

            if (stdAnchor && atdAnchor) {
                const staX = (stdAnchor[4] + atdAnchor[4]) / 2;
                staAnchor = [...stdAnchor];
                staAnchor[4] = staX;
            } else if (stdAnchor) {
                staAnchor = [...stdAnchor];
                staAnchor[4] = stdAnchor[4] + 35;
            }

            const ldAnchor = findAnchor(textItems, 'LD');
            const flAltAnchor = findAnchor(textItems, 'FlAlt');
            let maAnchor = null;

            if (ldAnchor && flAltAnchor) {
                const maX = (ldAnchor[4] + flAltAnchor[4]) / 2;
                maAnchor = [...ldAnchor];
                maAnchor[4] = maX;
            } else if (ldAnchor) {
                maAnchor = [...ldAnchor];
                maAnchor[4] = ldAnchor[4] + 35;
            }

            // Top Headers
            [
                { anchor: findAnchor(textItems, 'Date'), shiftX: -10, keys: ['j-date'] },
                { anchor: findAnchor(textItems, 'flight'), shiftX: -8, keys: ['j-flt'] },
                { anchor: findAnchor(textItems, 'Ac.Reg'), shiftX: -5, keys: ['j-reg'] },
                { anchor: findAnchor(textItems, 'Dep'), shiftX: -5, keys: ['j-dep'] },
                { anchor: findAnchor(textItems, 'Arr'), shiftX: -5, keys: ['j-arr'] },
                { anchor: stdAnchor, shiftX: -5, keys: ['j-std'] },
                { anchor: staAnchor, shiftX: -5, keys: ['j-sta'] }
            ].forEach(h => drawLegData(h.anchor, h.shiftX, h.keys));

            // Main & Fuel Tables
            const mainRefY = (atdAnchor || findAnchor(textItems, 'TKOF') || [0,0,0,0,0, 680 + headerDrop])[5] - headerDrop;
            const fuelRefY = (findAnchor(textItems, 'Init') || findAnchor(textItems, 'UplfW') || [0,0,0,0,0, 480 + headerDrop])[5] - headerDrop;

            const logColumnDefs = [
                // FIX: ATD now strictly maps to j-out (Off-Block) instead of j-atd, preventing Take-Off duplication
                { search: 'ATD', keys: ['j-out'], shiftX: -5, category: 'main' },
                { search: 'ATA', keys: ['j-in'], shiftX: -5, category: 'main' },
                { search: 'Off-Block', keys: ['j-out'], shiftX: -5, category: 'main' },
                { search: 'TKOF', keys: ['j-off'], shiftX: -5, category: 'main' },
                { search: 'TDWN', keys: ['j-on'], shiftX: -5, category: 'main' },
                { search: 'Blk', keys: ['j-block'], shiftX: -5, category: 'main' },
                { search: 'Flt', keys: ['j-flight'], shiftX: -5, category: 'main' },
                { search: 'NtBLK', keys: ['j-night'], shiftX: -5, category: 'main' },
                { search: 'TO', keys: ['j-to'], shiftX: -5, category: 'main' },
                { search: 'LD', keys: ['j-ldg'], shiftX: -5, category: 'main' },
                { anchor: maAnchor, search: 'MA', keys: ['j-ldg-type'], shiftX: -5, category: 'main' },
                { search: 'FlAlt', keys: ['j-flt-alt'], shiftX: -5, category: 'main' },
                { search: 'DETAIL', keys: ['j-ldg-detail'], shiftX: -5, category: 'main' },
                { search: 'Init', keys: ['j-init'], shiftX: -5, category: 'fuel' },
                { search: 'UplfW', keys: ['j-uplift-w'], shiftX: -5, category: 'fuel' },
                { search: 'UplfV', keys: ['j-uplift-vol'], shiftX: -5, category: 'fuel' },
                { search: 'Calc Ramp', keys: ['j-calc-ramp'], shiftX: -2, category: 'fuel' },
                { search: 'Act Ramp', keys: ['j-act-ramp'], shiftX: -2, category: 'fuel' },
                { search: 'Stdn', keys: ['j-shut'], shiftX: -5, category: 'fuel' },
                { search: 'Burn', keys: ['j-burn'], shiftX: -5, category: 'fuel' },
                { search: 'Fuel Disc', keys: ['j-disc'], shiftX: -2, category: 'fuel' },
                { search: 'Slip 1', keys: ['j-slip'], shiftX: -5, category: 'fuel' },
                { search: 'Slip 2', keys: ['j-slip-2'], shiftX: -5, category: 'fuel' },
                { search: 'ADL', keys: ['j-adl'], shiftX: -5, category: 'fuel' },
                { search: 'CHL', keys: ['j-chl'], shiftX: -5, category: 'fuel' },
                { search: 'INF', keys: ['j-inf'], shiftX: -5, category: 'fuel' },
                { search: 'Cargo', keys: ['j-cargo'], shiftX: -5, category: 'fuel' },
                { search: 'Mail', keys: ['j-mail'], shiftX: -5, category: 'fuel' },
                { search: 'BAG', keys: ['j-bag'], shiftX: -5, category: 'fuel' },
                { search: 'ZFW', keys: ['j-zfw'], shiftX: -5, category: 'fuel' }
            ];

            logColumnDefs.forEach(col => {
                const colAnchor = col.anchor || findAnchor(textItems, col.search);
                drawLegData(colAnchor, col.shiftX, col.keys, col.category === 'fuel' ? fuelRefY : mainRefY);
            });

            // 6. DRAW SIGNATURE
            const sigAnchor = findAnchor(textItems, "Captain's Signature");
            const padsObj = typeof pads !== 'undefined' ? pads : null;
            if (sigAnchor && padsObj?.main?.pad && !padsObj.main.pad.isEmpty()) {
                try {
                    const sigImage = await pdfDoc.embedPng(padsObj.main.pad.toDataURL());
                    page.drawImage(sigImage, { x: sigAnchor[4] + 120, y: sigAnchor[5] - 15, width: 200, height: 50 });
                } catch (e) { console.warn("Signature skipped"); }
            }

            // 7. DRAW CREW ROSTER (STRICT ORDER: CP -> FO -> IS -> PU -> DHC -> OTHERS)
            const crewCols = {};
            ['DUTY', 'Duty time', 'Night duty', 'Alwd. time', 'LEGS'].forEach(k => {
                const a = findAnchor(textItems, k);
                if (a) crewCols[k] = a[4];
            });

            let crewBaselineY = (findAnchor(textItems, 'DUTY') || findAnchor(textItems, 'OP') || [0,0,0,0,0, 333 + headerDrop])[5] - headerDrop;
            const sectorsString = 'x'.repeat(legs.filter(l => l['j-flt'] || l['j-dep']).length);

            const getFDP = (startMins) => {
                const lastLeg = legs[legs.length - 1];
                const inTimeStr = lastLeg ? lastLeg['j-in'] : null;
                if (!inTimeStr || String(inTimeStr).trim() === '') return "";
                
                const onBlocksMins = typeof parseTimeString === 'function' ? parseTimeString(inTimeStr) : null;
                if (onBlocksMins == null || isNaN(onBlocksMins)) return "";
                
                let diff = onBlocksMins - startMins;
                if (diff < 0) diff += 1440;
                return typeof minsToTime === 'function' ? minsToTime(diff) : "";
            };

            const fcStartMins = typeof parseTimeString === 'function' ? parseTimeString(safeEl('j-duty-start')?.value) : 0;
            const ccStartMins = typeof parseTimeString === 'function' ? parseTimeString(safeEl('j-cc-duty-start')?.value) : 0;

            const flightDeckPositions = ['CP', 'FO', 'P1', 'P2', 'SO', 'CAPT', 'PIC', 'SIC'];

            const positionRank = {
                'CP': 1, 'CAPT': 1, 'PIC': 1, 'P1': 1,
                'FO': 2, 'SIC': 2, 'P2': 2,
                'SO': 3,
                'IS': 4, 'IFS': 4,
                'PU': 5, 'PURSER': 5, 'CS': 5,
                'DHC': 6, 'DEADHEAD': 6
            };

            const getCrewRank = (posStr) => {
                const p = String(posStr || '').trim().toUpperCase();
                return positionRank[p] ?? 99;
            };

            if (window.crewData && window.crewData.some(m => m.isManuallyEdited)) {
                activeCrewList = window.crewData;
            }

            const sortedCrew = [...activeCrewList].sort((a, b) => getCrewRank(a.Position) - getCrewRank(b.Position));
            const extractEmpId = m => m.EmployeeID || m.EmployeeId || m.StaffNo || m.StaffNumber || m.Code || m.Id || m.id || '';
            
            sortedCrew.forEach((member, i) => {
                const baseRowGap = journeyConfig?.rowGap || 17;
                const y = crewBaselineY - (i * baseRowGap);
                
                let posUpper = String(member.Position || member.pos || '').trim().toUpperCase();
                
                const isDHC = posUpper === 'DHC' || posUpper === 'DEADHEAD' || member.status === 'DHC';
                
                if (posUpper === 'IFS') posUpper = 'IS';
                if (['CS', 'PURSER'].includes(posUpper)) posUpper = 'PU';

                const isFC = flightDeckPositions.includes(posUpper);
                const myStart = isFC ? fcStartMins : ccStartMins;

                if (crewCols['DUTY']) {
                    const opX = crewCols['DUTY'];
                    const staffNo = String(extractEmpId(member)).toUpperCase();

                    page.drawText(staffNo, { x: opX - 175, y, size: nameFontSize, font });
                    page.drawText(posUpper, { x: opX - 140, y, size: nameFontSize, font });
                    
                    const printName = member.FirstName ? `${member.FirstName} ${member.LastName || ''}` : (member.name || member.Name || '');
                    page.drawText(printName.trim().toUpperCase(), { x: opX - 125, y, size: nameFontSize, font });
                    
                    // FIX: Prints exact status from the popup (OP or DHC)
                    const printStatus = member.status ? String(member.status).toUpperCase() : (isDHC ? "DHC" : "OP");
                    page.drawText(printStatus, { x: opX, y, size: nameFontSize, font });
                }
                
                // FIX: DHC Crew now have their Duty Times, Night Duty, and FDP limits printed!
                if (!shouldHideDutyTimes) {
                    
                    const finalDutyTime = member.isManuallyEdited ? (member.dutyTime || "") : getFDP(myStart);
                    const finalNightDuty = member.isManuallyEdited ? (member.nightTime || "") : (typeof getNightDutyForCrew === 'function' ? getNightDutyForCrew(myStart) : '');
                    const finalMaxFdp = member.isManuallyEdited ? (member.maxFdp || "") : (isFC ? (safeEl('j-max-fdp')?.value || '') : (safeEl('j-cc-max-fdp-hidden')?.value || ''));

                    if (crewCols['Duty time']) page.drawText(finalDutyTime, { x: crewCols['Duty time'], y, size: nameFontSize, font });
                    if (crewCols['Night duty']) page.drawText(finalNightDuty, { x: crewCols['Night duty'], y, size: nameFontSize, font });
                    if (crewCols['Alwd. time']) page.drawText(finalMaxFdp, { x: crewCols['Alwd. time'], y, size: nameFontSize, font });
                    if (crewCols['LEGS']) page.drawText(sectorsString, { x: crewCols['LEGS'], y, size: nameFontSize, font });
                }
            });

            // 8. FINAL SAVE AND EXPORT
            const outBytes = await pdfDoc.save();
            const fltStr = (safeEl('j-flt')?.value || "FLT").replace(/\s+/g, '');
            const filename = `JOURNEY_LOG_${fltStr}.pdf`;

            if (mode === 'email' && /iPhone|iPad|iPod|Android/i.test(navigator.userAgent)) {
                if (typeof sharePdf === 'function') {
                    await sharePdf(outBytes, filename, `Journey Log: ${fltStr}`, "Journey Log attached.");
                } else if (typeof downloadBlob === 'function') {
                    downloadBlob(outBytes, filename);
                }
            } else {
                if (typeof downloadBlob === 'function') downloadBlob(outBytes, filename);
            }

            if (typeof createModal === 'function') {
                const userChoice = await createModal({
                    title: 'Journey Log Generated',
                    message: '<div style="text-align:center;">Save this log and start a new day?<br>Click <strong>Save Log</strong> to store it permanently and clear leg data.<br>Click <strong>Keep Data</strong> to make changes and generate again.</div>',
                    confirmText: 'Save Log',
                    cancelText: 'Keep Data',
                    type: 'info',
                    icon: '📋',
                    centered: true
                });

                if (userChoice) {
                    const blob = new Blob([outBytes], { type: 'application/pdf' });
                    if (typeof saveJourneyLog === 'function') {
                        await saveJourneyLog(blob, { 
                            flight: fltStr, 
                            date: safeEl('j-date')?.value || new Date().toISOString().slice(0, 10), 
                            legCount: legs.length 
                        });
                    }
                    if (typeof showToast === 'function') showToast('Journey log saved', 'success');
                    if (typeof performDataReset === 'function') await performDataReset(false, false);
                }
            }

        } catch (e) {
            console.error("Log Gen Error:", e);
            if (typeof isFinalizingJourneyLog !== 'undefined') isFinalizingJourneyLog = false;
            if (typeof logSecurityEvent === 'function') await logSecurityEvent('JOURNEY_LOG_ERROR', { error: e.message, mode });
            if (typeof showToast === 'function') {
                showToast("Error generating Log: " + e.message, "error");
            } else {
                alert("Error generating Log: " + e.message);
            }
        }
    };
// ==========================================
// 11. Download Managment
// ==========================================

    async function sharePdf(pdfBytes, filename, subject, body) {
        // Create Blob and File in one clean line
        const file = new File([new Blob([pdfBytes], { type: 'application/pdf' })], filename, { type: 'application/pdf' });

        // Fire-and-forget clipboard copy (silently handles failure if permissions are denied)
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText("ofp@airastana.com").catch(() => {});
        }

        // Try native iOS/iPadOS Share Sheet
        if (navigator.canShare && navigator.canShare({ files: [file] })) {
            try {
                await navigator.share({
                    files: [file],
                    title: subject,
                    text: body || subject
                });
                return; // Native share successful
            } catch (err) {
                console.warn("Share cancelled or failed, falling back to download.");
                // Let it fall through to downloadBlob
            }
        }
        
        // Fallback for Desktop browsers or unsupported devices
        downloadBlob(pdfBytes, filename);
    }

    // High-performance download with Memory Leak protection
    function downloadBlob(bytes, name) {
        const blob = new Blob([bytes], { type: 'application/pdf' });
        const url = URL.createObjectURL(blob);
        
        const link = document.createElement('a');
        link.href = url;
        link.download = name;
        
        // Modern DOM appending and clicking
        document.body.appendChild(link);
        link.click();
        link.remove(); 
        
        // CRITICAL: Release the memory back to the iPad after a short delay
        setTimeout(() => URL.revokeObjectURL(url), 100);
    }

// ==========================================
// 10. OFP Download
// ==========================================
    
    function generateOFPDFilename(flight, date, suffix = '') {
        // Condensed regex and fallback logic
        const cleanFlight = (flight || 'OFP').replace(/[^a-zA-Z0-9-]/g, '') || 'OFP';
        const cleanDate = (date || '').replace(/\//g, '-').replace(/[^a-zA-Z0-9-]/g, '') || 'nodate';
        
        return `${cleanFlight}_${cleanDate}${suffix ? '_' + suffix : ''}.pdf`;
    }

    window.showOFPFinalizeModal = function(pdfBytes, filename, flt, date) {
        if (!pdfBytes) {
            if (typeof showToast === 'function') showToast("No PDF data to finalize", "error");
            return;
        }

        window.lastGeneratedOFPPdfBytes = pdfBytes;

        const safeToast = (msg, type = 'info') => {
            if (typeof showToast === 'function') showToast(msg, type);
            else if (type === 'error') alert(msg);
        };

        const toBlob = (data) => (data instanceof Blob) ? data : new Blob([data], { type: 'application/pdf' });

        const bodyHTML = `
            <div id="ofp-finalize-actions" style="display: flex; flex-direction: column; gap: 10px; margin-top: 5px;">
                <button id="btn-ofp-skyplan" style="padding: 14px; background: var(--accent, #007aff); border: none; color: white; border-radius: 12px; font-weight: 700; cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 8px;">
                    ☁️ Upload to Cloud
                </button>
                <button id="btn-ofp-email" style="padding: 12px; background: var(--input, #2c2c2e); border: 1px solid var(--border, #38383a); color: var(--text, #ffffff); border-radius: 12px; font-weight: 600; cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 8px;">
                    📧 Send via Email
                </button>
                <button id="btn-ofp-download" style="padding: 12px; background: var(--input, #2c2c2e); border: 1px solid var(--border, #38383a); color: var(--text, #ffffff); border-radius: 12px; font-weight: 600; cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 8px;">
                    💾 Download PDF
                </button>
            </div>
        `;

        if (typeof createModal !== 'function') {
            const blob = toBlob(pdfBytes);
            if (typeof downloadBlob === 'function') downloadBlob(blob, filename);
            return;
        }

        createModal({
            title: 'OFP Submission',
            message: `Select submission method for <strong>${flt || 'Flight'}</strong> (${date || ''}):`,
            icon: '✈️',
            cancelText: 'Modify',
            bodyHTML: bodyHTML,
            compact: true
        });

        // Tag the newly created modal overlay directly
        const submissionDialog = document.body.lastElementChild;
        if (submissionDialog) {
            submissionDialog.setAttribute('id', 'ofp-submission-dialog');
            const confirmBtn = submissionDialog.querySelector('#modal-confirm');
            if (confirmBtn) confirmBtn.style.display = 'none';
        }

        const closeSubmissionModal = () => {
            const modal = document.getElementById('ofp-submission-dialog') || submissionDialog;
            if (modal && modal.parentNode) {
                modal.remove();
            }
        };

        const executeActionAndReset = async (actionCallback) => {
            // Immediately destroy the submission modal so it cannot linger in the background
            closeSubmissionModal();

            let actionSucceeded = false;
            try {
                await actionCallback();
                actionSucceeded = true;
            } catch (err) {
                console.error('[Action Error]', err);
                safeToast(`Action failed: ${err?.message || err}`, 'error');
                return;
            }

            if (!actionSucceeded) return;

            // Post-send reset prompt
            setTimeout(async () => {
                const userConfirmed = await createModal({
                    title: 'OFP Generated',
                    message: '<div style="text-align:center;">Click <strong>Close</strong> to wipe the active OFP.<br>Click <strong>Modify</strong> to keep editing.</div>',
                    confirmText: 'Close',
                    cancelText: 'Modify',
                    icon: '✅',
                    type: 'info',
                    centered: true
                });

                if (!userConfirmed) {
                    window.lastGeneratedOFPPdfBytes = null;
                    return;
                }

                try {
                    const activeId = localStorage.getItem('activeOFPId');
                    if (activeId && window.lastGeneratedOFPPdfBytes) {
                        const loggedBlob = toBlob(window.lastGeneratedOFPPdfBytes);

                        if (typeof updateOFP === 'function') {
                            await updateOFP(activeId, { 
                                finalized: true, 
                                isActive: false, 
                                loggedPdfData: loggedBlob, 
                                finalizedAt: new Date().toISOString() 
                            });
                        }
                        safeToast("OFP finalized and logged", 'success');
                    }

                    if (typeof performDataReset === 'function') await performDataReset(true, false);
                    if (typeof setOFPLoadedState === 'function') setOFPLoadedState(false);
                    localStorage.removeItem('activeOFPId');
                    
                    setTimeout(() => {
                        if (typeof updateEmptyStates === 'function') updateEmptyStates();
                        if (document.querySelector('.tool-section.active')) {
                            if (typeof runFlightLogCalculations === 'function') runFlightLogCalculations();
                            if (typeof validateOFPInputs === 'function') validateOFPInputs();
                        }
                    }, 100);

                } catch (error) {
                    console.error("Failed to save logged OFP:", error);
                    safeToast("Error finalizing OFP data: " + error.message, 'error');
                } finally {
                    window.lastGeneratedOFPPdfBytes = null;
                }
            }, 100);
        };

        const skyBtn = document.getElementById('btn-ofp-skyplan');
        if (skyBtn) {
            skyBtn.onclick = () => {
                skyBtn.disabled = true;
                executeActionAndReset(async () => {
                    if (typeof uploadOFPToSkyplan !== 'function') {
                        throw new Error('Skyplan upload service unavailable');
                    }
                    await uploadOFPToSkyplan(pdfBytes, filename);
                    safeToast('OFP uploaded to Cloud', 'success');
                });
            };
        }

        const emailBtn = document.getElementById('btn-ofp-email');
        if (emailBtn) {
            emailBtn.onclick = () => {
                executeActionAndReset(async () => {
                    const subject = `OFP: ${flt || ''} ${date || ''}`.trim();
                    if (typeof sharePdf === 'function') {
                        await sharePdf(pdfBytes, filename, subject, `Please find attached the OFP for flight ${flt} on ${date}`);
                    } else if (typeof downloadBlob === 'function') {
                        downloadBlob(toBlob(pdfBytes), filename);
                    } else {
                        throw new Error('PDF sharing service unavailable');
                    }
                });
            };
        }

        const downloadBtn = document.getElementById('btn-ofp-download');
        if (downloadBtn) {
            downloadBtn.onclick = () => {
                executeActionAndReset(async () => {
                    if (typeof downloadBlob === 'function') {
                        downloadBlob(toBlob(pdfBytes), filename);
                    } else {
                        throw new Error('Download service unavailable');
                    }
                });
            };
        }
    };

    window.DownloadOFP = async function(mode = 'download') {
        const container = document.getElementById('download-progress-container');
        if (container) container.style.display = 'block';

        try {
            if (typeof logSecurityEvent === 'function') {
                await logSecurityEvent('OFP_DOWNLOAD', { 
                    mode, 
                    fileName: window.originalFileName || '', 
                    timestamp: new Date().toISOString() 
                });
            }

            if (!window.ofpPdfBytes) {
                if (container) container.style.display = 'none';
                alert("Please Upload the OFP PDF first.");
                return;
            }

            const pdfLib = window.PDFLib || (typeof PDFLib !== 'undefined' ? PDFLib : null);
            if (!pdfLib) throw new Error("PDFLib library is not loaded.");

            // 1. Load original vector PDF
            const sourcePdfDoc = await pdfLib.PDFDocument.load(window.ofpPdfBytes);
            const totalPages = sourcePdfDoc.getPageCount();

            // 2. Create output PDF
            const newPdf = await pdfLib.PDFDocument.create();

            // 3. Determine Cutoff
            const cutoff = typeof window.cutoffPageIndex === 'number' ? window.cutoffPageIndex : -1;
            const lastPageIndex = (cutoff > 2 && cutoff < totalPages - 1) ? cutoff : totalPages - 1;

            // 4. Copy vector pages
            const pagesToCopy = Array.from({ length: lastPageIndex + 1 }, (_, i) => i);
            const copiedPages = await newPdf.copyPages(sourcePdfDoc, pagesToCopy);
            
            const fontB = await newPdf.embedFont(pdfLib.StandardFonts.HelveticaBold);
            const fontR = await newPdf.embedFont(pdfLib.StandardFonts.Helvetica);

            const vLift = typeof V_LIFT !== 'undefined' ? V_LIFT : 0;
            const lHeight = typeof LINE_HEIGHT !== 'undefined' ? LINE_HEIGHT : 12;

            const getCoordX = coord => (coord && Array.isArray(coord.transform) && coord.transform.length > 4) ? coord.transform[4] : null;
            const getCoordY = coord => (coord && Array.isArray(coord.transform) && coord.transform.length > 5) ? coord.transform[5] : null;

            // Use standard for-loop to properly await async image embeddings per page
            for (let i = 0; i < copiedPages.length; i++) {
                const page = copiedPages[i];
                newPdf.addPage(page);
                
                // ── Front Page Overlays (Page 0) ──
                if (i === 0) {
                    const atisInputMode = typeof currentAtisInputMode !== 'undefined' ? currentAtisInputMode : 'typing';
                    const coordsObj = typeof frontCoords !== 'undefined' ? frontCoords : {};
                    const padsObj = typeof pads !== 'undefined' ? pads : null;

                    // Typing Mode
                    if (atisInputMode === 'typing') {
                        const lineHeight = 16;
                        
                        const drawWrappedField = (id, offset, coord) => {
                            const rawText = (document.getElementById(id)?.value || '').trim();
                            const baseX = getCoordX(coord);
                            const baseY = getCoordY(coord);
                            if (baseX === null || baseY === null || !rawText) return;

                            const lines = rawText.toUpperCase().match(/.{1,50}/g) || [rawText.toUpperCase()];
                            lines.forEach((line, idx) => {
                                page.drawText(line.trim(), {
                                    x: baseX + offset, 
                                    y: (baseY + vLift) - (idx * lineHeight), 
                                    size: 12, 
                                    font: fontB
                                });
                            });
                        };

                        drawWrappedField('front-atis', 40, coordsObj.atis);
                        drawWrappedField('front-atc', 50, coordsObj.atcLabel);
                    }

                    // Handwriting Mode (Awaited to avoid race condition)
                    if (atisInputMode === 'writing' && padsObj) {
                        const embedPad = async (padName, coord, xOffset, yOffset, width, height) => {
                            const baseX = getCoordX(coord);
                            const baseY = getCoordY(coord);
                            if (padsObj[padName]?.pad && !padsObj[padName].pad.isEmpty() && baseX !== null && baseY !== null) {
                                try {
                                    const dataUrl = padsObj[padName].pad.toDataURL();
                                    const img = await newPdf.embedPng(dataUrl);
                                    page.drawImage(img, {
                                        x: baseX + xOffset,
                                        y: baseY + yOffset,
                                        width, 
                                        height
                                    });
                                } catch (e) { 
                                    console.error(`${padName} drawing error:`, e); 
                                }
                            }
                        };
                        
                        await embedPad('atis', coordsObj.atis, 40, -15, 150, 40);
                        await embedPad('atc', coordsObj.atcLabel, 50, -15, 150, 40);
                    }

                    // PIC Block, Reason, Altimeters
                    const drawTextSafely = (id, coord, shiftX) => {
                        const val = (document.getElementById(id)?.value || document.getElementById(id)?.innerText || "").trim();
                        const baseX = getCoordX(coord);
                        const baseY = getCoordY(coord);
                        if (baseX !== null && baseY !== null && val && val !== '-') {
                            page.drawText(val.toUpperCase(), { 
                                x: baseX + shiftX, 
                                y: baseY + vLift, 
                                size: 12, 
                                font: fontB 
                            });
                        }
                    };

                    drawTextSafely('view-pic-block', coordsObj.picBlockLabel, 65);
                    drawTextSafely('front-extra-reason', coordsObj.reasonLabel, 175);
                    drawTextSafely('front-altm1', coordsObj.altm1, 50);
                    drawTextSafely('front-stby', coordsObj.stby, 40);
                    drawTextSafely('front-altm2', coordsObj.altm2, 50);

                    // Captain Signature (Awaited to prevent early PDF serialization)
                    const reasonX = getCoordX(coordsObj.reasonLabel);
                    const reasonY = getCoordY(coordsObj.reasonLabel);
                    if (padsObj?.main?.pad && !padsObj.main.pad.isEmpty() && reasonX !== null && reasonY !== null) {
                        try {
                            const sigImg = await newPdf.embedPng(padsObj.main.pad.toDataURL());
                            page.drawImage(sigImg, {
                                x: reasonX,
                                y: reasonY + 40,
                                width: 100, 
                                height: 35
                            });
                        } catch (e) { 
                            console.warn('Failed to embed signature:', e); 
                        }
                    }
                }

                // ── Flight Log Waypoint Overlays ──
                const drawWp = (list, pre) => {
                    if (!Array.isArray(list)) return;
                    
                    list.forEach((wp, idx) => {
                        if (wp && wp.page === i && !wp.isTakeoff) {
                            const mainY = wp.y_anchor;
                            if (typeof mainY !== 'number') return;

                            const getVal = id => (document.getElementById(id)?.value || "").trim();
                            
                            const a = getVal(`${pre}-a-${idx}`).replace(':', '');
                            const f = getVal(`${pre}-f-${idx}`);
                            const n = getVal(`${pre}-n-${idx}`);
                            const agl = getVal(`${pre}-agl-${idx}`);

                            if (wp.eto && typeof TIME_X !== 'undefined') {
                                page.drawText(wp.eto, { 
                                    x: TIME_X, 
                                    y: mainY + lHeight + vLift, 
                                    size: 12, 
                                    font: fontB, 
                                    color: pdfLib.rgb(0, 0, 0.5) 
                                });
                            }
                            if (a && typeof ATO_X !== 'undefined') {
                                page.drawText(a, { 
                                    x: ATO_X, 
                                    y: mainY + vLift, 
                                    size: 12, 
                                    font: fontR 
                                });
                            }
                            if (f && typeof FOB_X !== 'undefined') {
                                page.drawText(f, { 
                                    x: FOB_X, 
                                    y: mainY - lHeight + vLift, 
                                    size: 10, 
                                    font: fontB 
                                });
                            }
                            if (n && typeof NOTES_X !== 'undefined') {
                                page.drawText(n.toUpperCase(), { 
                                    x: NOTES_X, 
                                    y: mainY - lHeight + vLift, 
                                    size: 10, 
                                    font: fontB 
                                });
                            }
                            if (agl) {
                                page.drawText(agl, { 
                                    x: 115, 
                                    y: mainY - lHeight + vLift, 
                                    size: 10, 
                                    font: fontB 
                                });
                            }
                        }
                    });
                };

                if (typeof waypoints !== 'undefined') drawWp(waypoints, 'o');
                if (typeof alternateWaypoints !== 'undefined') drawWp(alternateWaypoints, 'a');
            }

            // 5. Save PDF
            const bytes = await newPdf.save();
            const flt = (document.getElementById('view-flt')?.innerText || document.getElementById('j-flt')?.value || 'OFP').replace(/\s+/g, '');
            const date = (document.getElementById('view-date')?.innerText || document.getElementById('j-date')?.value || '').trim();
            const filename = typeof generateOFPDFilename === 'function' ? generateOFPDFilename(flt, date) : `OFP_${flt}.pdf`;
            
            window.lastGeneratedOFPPdfBytes = bytes;

            if (container) container.style.display = 'none';

            // 6. Display Modal or Fallback Download
            if (typeof showOFPFinalizeModal === 'function') {
                showOFPFinalizeModal(bytes, filename, flt, date);
            } else if (typeof downloadBlob === 'function') {
                downloadBlob(new Blob([bytes], { type: 'application/pdf' }), filename);
            }

        } catch (error) {
            window.lastGeneratedOFPPdfBytes = null;
            console.error("Download Error:", error);
            const msg = error ? (error.message || String(error)) : "Unknown error";
            if (typeof logSecurityEvent === 'function') await logSecurityEvent('OFP_DOWNLOAD_ERROR', { error: msg, mode });
            alert("Error generating PDF: " + msg);
        } finally {
            if (container) container.style.display = 'none';
        }
    };

// ==========================================
// 12. LOCAL STORAGE
// ==========================================

    const SAVE_IDS = [
        'j-flt', 'j-reg', 'j-date', 'j-dep', 'j-dest', 'j-altn', 'j-alt2', 'j-std','front-extra-kg',
        'j-out', 'j-off', 'j-on', 'j-in', 'j-night', 'j-night-calc',
        'j-to', 'j-ldg', 'j-ldg-type', 'j-flt-alt', 'j-ldg-detail',
        'j-init', 'j-uplift-w', 'j-uplift-vol', 'j-act-ramp', 'j-shut', 'j-slip', 'j-slip-2',
        'j-adl', 'j-chl', 'j-inf', 'j-bag', 'j-cargo', 'j-mail', 'j-zfw',
        'j-duty-start', 'j-cc-duty-start', 'j-max-fdp', 'j-fc-count', 'j-cc-count','j-report-type', 'front-extra-reason',
        'front-atis', 'front-atc', 'front-altm1', 'front-stby', 'front-altm2', 'view-pic-block'
    ];

    async function saveState() {
        if (!isAppLoaded) return;

        const activeId = localStorage.getItem('activeOFPId');
        if (!activeId) return;

        // O(n) Waypoint Extractor
        const userWaypoints = waypoints.map((_, i) => ({
            ato: el(`o-a-${i}`)?.value || "",
            fuel: el(`o-f-${i}`)?.value || "",
            notes: el(`o-n-${i}`)?.value || "",
            agl: el(`o-agl-${i}`)?.value || ""
        }));

        const combinedInputs = {};
        
        // Grab persistent text inputs instantly
        if (typeof PERSISTENT_INPUT_IDS !== 'undefined') {
            PERSISTENT_INPUT_IDS.forEach(id => {
                const element = el(id);
                if (element) combinedInputs[id] = element.value;
            });
        }

        // Helper to extract Canvas data cleanly without blocking UI
        const extractPadData = (padDef, backupKey) => {
            if (padDef?.pad && !padDef.pad.isEmpty()) {
                const data = padDef.pad.toDataURL();
                if (typeof data === 'string' && data.startsWith('data:image/png') && data.length > 100) {
                    localStorage.setItem(`drawing_backup_${activeId}_${backupKey}`, data);
                    return data;
                }
            }
            return null;
        };

        // Extract Drawings
        if (currentAtisInputMode === 'writing') {
            combinedInputs['front-atis-drawing'] = extractPadData(pads.atis, 'atis');
            combinedInputs['front-atc-drawing'] = extractPadData(pads.atc, 'atc');
        } else {
            combinedInputs['front-atis-drawing'] = null;
            combinedInputs['front-atc-drawing'] = null;
        }
        
        combinedInputs.signature = extractPadData(pads.main, 'signature');

        // Fire-and-forget IndexedDB save
        if (typeof saveOFPUserData === 'function') {
            saveOFPUserData(Number(activeId), userWaypoints, combinedInputs).catch(e => console.warn('Failed to save user data', e));
        }

        // Build base app state
        const state = {
            inputs: {},
            dailyLegs: dailyLegs || [],
            dutyStartTime: dutyStartTime,
            version: typeof APP_VERSION !== 'undefined' ? APP_VERSION : '1.0',
            timestamp: new Date().toISOString(),
            savedTaxiValue: (typeof fuelData !== 'undefined' ? fuelData.find(x => x.name === "TAXI")?.fuel : null) || 200
        };

        SAVE_IDS.forEach(id => {
            const element = el(id);
            if (element) state.inputs[id] = element.value;
        });

        // Save Fallback Sync
        try {
            localStorage.setItem('efb_log_state_fallback', JSON.stringify(state));
        } catch (e) {
            console.error('Storage full or error:', e);
        }

        // Save Encrypted Async
        if (typeof encryptData === 'function') {
            encryptData(state)
                .then(encryptedState => localStorage.setItem('efb_log_state', encryptedState))
                .catch(err => console.warn('Encryption save failed, relying on fallback.', err));
        }
    }

    async function loadState() {
        let raw = localStorage.getItem('efb_log_state');
        let state = null;

        try {
            // 1. Try Encrypted First
            if (raw && typeof decryptData === 'function') {
                try {
                    state = await decryptData(raw);
                } catch (e) {
                    console.warn("Decryption failed, falling back to plain storage.");
                }
            }

            // 2. Try Fallbacks
            if (!state) {
                raw = localStorage.getItem('efb_log_state_fallback') || localStorage.getItem('efb_log_state_plain');
                if (raw) state = JSON.parse(raw);
            }

            // 3. Exit if empty
            if (!state) {
                console.log("No saved app state found.");
                return;
            }

            // 4. Restore Data
            if (state.inputs) {
                Object.keys(state.inputs).forEach(id => {
                    const val = state.inputs[id];
                    if (val != null && val !== "") safeSet(id, val);
                });
            }

            if (state.dailyLegs) {
                dailyLegs = state.dailyLegs;
                if (typeof renderJourneyList === 'function') renderJourneyList();
            }

            if (state.dutyStartTime !== undefined) {
                dutyStartTime = state.dutyStartTime;
                if (typeof calcDutyLogic === 'function') calcDutyLogic();
            }

            // 5. Trigger Calculations
            if (typeof runFlightLogCalculations === 'function') runFlightLogCalculations();
            if (typeof syncLastWaypoint === 'function') syncLastWaypoint();

        } catch (e) {
            console.error("Fatal Load Error:", e);
        } finally {
            isAppLoaded = true;
        }
    }

    async function exportAllData() {
        try {
            const data = {
                version: typeof APP_VERSION !== 'undefined' ? APP_VERSION : '1.0',
                exportDate: new Date().toISOString(),
                flightData: {
                    dailyLegs: dailyLegs || [],
                    waypoints: waypoints || [],
                    alternateWaypoints: alternateWaypoints || [],
                    fuelData: fuelData || []
                },
                settings: JSON.parse(localStorage.getItem('efb_settings') || '{}'),
                state: JSON.parse(localStorage.getItem('efb_log_state_fallback') || localStorage.getItem('efb_log_state_plain') || '{}')
            };
            
            const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `efb-backup-${new Date().toISOString().split('T')[0]}.json`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            
            setTimeout(() => URL.revokeObjectURL(url), 100); // Memory leak prevention
            
            if (typeof showToast !== 'undefined') showToast('Data exported successfully');
            
        } catch (error) {
            console.error('Export failed:', error);
            if (typeof showToast !== 'undefined') showToast('Export failed: ' + error.message, 'error');
        }
    }

    window.recoverLostData = async function() {
        const confirmed = await createModal({
            title: 'Data Recovery',
            message: 'This will attempt to recover any lost data.<br>Continue?',
            confirmText: 'Recover',
            cancelText: 'Cancel',
            type: 'error',
            icon: '🔄',
            centered: true
        });
                
        if (!confirmed) return;

        const methods = [
            { key: 'efb_log_state', encrypted: true },
            { key: 'efb_log_state_fallback', encrypted: false },
            { key: 'efb_log_state_plain', encrypted: false }
        ];
        
        for (const method of methods) {
            try {
                const data = localStorage.getItem(method.key);
                if (!data) continue;
                
                let state;
                if (method.encrypted && typeof decryptData === 'function') {
                    state = await decryptData(data);
                } else {
                    state = JSON.parse(data);
                }
                
                if (state && state.inputs) {
                    Object.keys(state.inputs).forEach(id => {
                        if (state.inputs[id]) safeSet(id, state.inputs[id]);
                    });
                    
                    if (typeof showToast !== 'undefined') showToast(`Recovered data from ${method.encrypted ? 'encrypted' : 'unencrypted'} storage`, 'success');
                    
                    // Trigger UI updates
                    if (typeof runFlightLogCalculations === 'function') runFlightLogCalculations();
                    return;
                }
            } catch (e) {
                console.warn(`Recovery from ${method.key} failed:`, e);
            }
        }
        if (typeof showToast !== 'undefined') showToast("No recoverable data found", 'info');
    };

    async function confirmFactoryReset() {
        const confirmed = await createModal({
            title: 'Factory Reset',
            message: 'WARNING: This will delete ALL data including flight data, settings, PIN, and audit logs.<br><br>This action cannot be undone. Continue?',
            confirmText: 'Reset',
            cancelText: 'Cancel',
            type: 'error',
            icon: '⚠️',
            centered: true
        });

        if (!confirmed) return;

        try {
            // 1. Clear Local/Session Storage completely
            localStorage.clear();
            sessionStorage.clear();

            // 2. Clear IndexedDB (Awaiting strictly to prevent race conditions during reload)
            const db = await getDB();
            const storesToClear = ['ofps', 'files', 'ofp_orders', 'ofp_user_data', 'journey_logs'].filter(s => db.objectStoreNames.contains(s));
            
            if (storesToClear.length > 0) {
                await new Promise((resolve, reject) => {
                    const tx = db.transaction(storesToClear, 'readwrite');
                    storesToClear.forEach(s => tx.objectStore(s).clear());
                    tx.oncomplete = resolve;
                    tx.onerror = reject;
                });
            }

            // 3. Unregister Service Workers (Wipes app cache)
            if ('serviceWorker' in navigator) {
                const registrations = await navigator.serviceWorker.getRegistrations();
                await Promise.all(registrations.map(reg => reg.unregister()));
            }

            if (typeof showToast !== 'undefined') showToast('All data reset. Reloading app...', 'info');
            
            // Force Hard Reload
            setTimeout(() => window.location.replace(window.location.href), 1500);

        } catch (e) {
            console.error('Factory Reset encountered errors:', e);
            alert("Reset partially failed. Please manually clear your browser data.");
        }
    }

    async function performDataReset(preserveDailyLegs = true, setLoadedState = true) {

        // 1. Reset Arrays & App State
        waypoints = [];
        alternateWaypoints = [];
        fuelData = [];
        blockFuelValue = 0;
        window.cutoffPageIndex = -1;
        window.ofpPdfBytes = null;
        window.lastGeneratedOFPPdfBytes = null;
        window.originalFileName = "Logged_OFP.pdf";
        
        frontCoords = { atis: null, atcLabel: null, altm1: null, stby: null, altm2: null, picBlockLabel: null, reasonLabel: null };

        if(typeof clearPdfDB === 'function') await clearPdfDB();

        // 2. Wipe UI Components efficiently
        const wipeText = ids => ids.forEach(id => { const e = document.getElementById(id); if (e) e.textContent = "-"; });
        const wipeInput = ids => ids.forEach(id => { const e = document.getElementById(id); if (e) e.value = ""; });
        const wipeZero = ids => ids.forEach(id => { const e = document.getElementById(id); if (e) e.textContent = "00:00"; });
        
        wipeText(['view-flt', 'view-reg', 'view-date', 'view-dep', 'view-dest', 'view-std-text', 'view-sta-text', 'view-altn', 'view-ci', 'view-dest-route', 'view-altn-route', 'view-altn2', 'view-min-block', 'view-pic-block', 'view-mtow', 'view-mlw', 'view-mzfw', 'view-mpld', 'view-fcap', 'view-dow', 'view-tow', 'view-lw', 'view-zfw','view-era','view-crz-wind-temp', 'view-seats-stn-jmp']);
        
        const inputsToWipe = ['front-atis', 'front-atc', 'front-altm1', 'front-stby', 'front-altm2', 'front-extra-kg', 'front-extra-reason', 'ofp-atd-in', 'view-pic-block', 'j-flt', 'j-reg', 'j-date', 'j-dep', 'j-dest', 'j-altn', 'j-std', 'j-out', 'j-off', 'j-on', 'j-in', 'j-night', 'j-night-calc', 'j-to', 'j-ldg', 'j-ldg-type', 'j-flt-alt', 'j-ldg-detail', 'j-init', 'j-uplift-w', 'j-uplift-vol', 'j-act-ramp', 'j-shut', 'j-slip', 'j-slip-2', 'j-adl', 'j-chl', 'j-inf', 'j-bag', 'j-cargo', 'j-mail', 'j-zfw', 'ofp-file-in', 'journey-log-file'];
        
        if (!preserveDailyLegs) {
            inputsToWipe.push('j-duty-start', 'j-cc-duty-start', 'j-max-fdp', 'j-fc-count', 'j-cc-count');
            if (typeof PERSIST_AUTH_KEY !== 'undefined') localStorage.removeItem(PERSIST_AUTH_KEY);
        }
        
        wipeInput(inputsToWipe);
        wipeZero(['j-block', 'j-flight', 'j-burn', 'j-calc-ramp', 'j-disc']);

        // 3. Clear Dynamic Tables
        ['ofp-tbody', 'altn-tbody', 'fuel-tbody'].forEach(id => {
            const tb = document.getElementById(id);
            if(tb) tb.innerHTML = '<tr><td colspan="13" style="text-align:center;color:gray;padding:20px">No data</td></tr>';
        });

        // 4. End-of-Day Logic
        if (!preserveDailyLegs) {
            const journeyList = document.getElementById('journey-list-body');
            if (journeyList) journeyList.innerHTML = '<tr><td colspan="5" style="text-align:center; color:gray; padding:20px;">No legs.</td></tr>';
            dailyLegs = []; 
            dutyStartTime = null;
            
            localStorage.removeItem('efb_log_state');
            localStorage.removeItem('efb_log_state_fallback'); 
            localStorage.removeItem('efb_log_state_plain');
            localStorage.removeItem('activeOFPId');
        }

        // 5. Reset UI View States
        const container = document.getElementById('pdf-render-container');
        const fallback = document.getElementById('pdf-fallback');
        if (container) { container.innerHTML = ''; container.style.display = 'none'; }
        if (fallback) { fallback.innerHTML = '<span style="font-size:30px; margin-bottom:10px;">📄</span>No OFP uploaded yet.'; fallback.style.display = 'flex'; }

        // 6. Clear Memory Pads
        ['main', 'atis', 'atc'].forEach(padName => {
            if (typeof pads !== 'undefined' && pads[padName]?.pad) pads[padName].pad.clear();
        });

        // 7. DB State Sync
        if (preserveDailyLegs) {
            try {
                const savedState = localStorage.getItem('efb_log_state');
                const fallbackState = localStorage.getItem('efb_log_state_fallback');
                let stateObj = {};

                if (savedState && typeof decryptData === 'function') {
                    try { stateObj = await decryptData(savedState); } catch(e) { stateObj = JSON.parse(savedState); }
                } else if (fallbackState) {
                    stateObj = JSON.parse(fallbackState);
                }

                const newState = { dailyLegs: stateObj.dailyLegs || [], dutyStartTime: stateObj.dutyStartTime || null, inputs: {} };
                
                ['j-duty-start', 'j-cc-duty-start', 'j-max-fdp', 'j-fc-count', 'j-cc-count'].forEach(key => {
                    if (stateObj?.inputs?.[key]) newState.inputs[key] = stateObj.inputs[key];
                });

                if (typeof encryptData === 'function') {
                    localStorage.setItem('efb_log_state', await encryptData(newState));
                } else {
                    localStorage.setItem('efb_log_state_fallback', JSON.stringify(newState));
                }
            } catch (e) {
                console.error("Error processing preserved state:", e);
                localStorage.removeItem('efb_log_state');
            }
        }

        // 8. UI Finalization
        if (setLoadedState && typeof setOFPLoadedState === 'function') setOFPLoadedState(false);
        if (typeof validateOFPInputs === 'function') validateOFPInputs();
    }

// ==========================================
// 13. IndexedDB
// ==========================================

    // One connection reused across the app.
    function getDB() {
        if (!dbPromise) {
            dbPromise = new Promise((resolve, reject) => {
                const request = indexedDB.open("EFB_PDF_DB", 11);

                request.onupgradeneeded = function(e) {
                    const db = e.target.result;
                    const oldVersion = e.oldVersion;
                    const tx = e.target.transaction;

                    if (!db.objectStoreNames.contains("ofp_user_data")) {
                        db.createObjectStore("ofp_user_data", { keyPath: "ofpId" });
                    }
                    if (!db.objectStoreNames.contains("ofps")) {
                        const ofpStore = db.createObjectStore("ofps", { keyPath: "id", autoIncrement: true });
                        ofpStore.createIndex("flight", "flight", { unique: false });
                        ofpStore.createIndex("date", "date", { unique: false });
                        ofpStore.createIndex("uploadTime", "uploadTime", { unique: false });
                        ofpStore.createIndex("isActive", "isActive", { unique: false });
                        ofpStore.createIndex("order", "order", { unique: false });
                    }
                    if (oldVersion < 2 && !db.objectStoreNames.contains("files")) {
                        db.createObjectStore("files");
                    }
                    if (oldVersion < 4 && oldVersion >= 3) {
                        const store = tx.objectStore("ofps");
                        store.openCursor().onsuccess = (evt) => {
                            const cursor = evt.target.result;
                            if (cursor) {
                                const ofp = cursor.value;
                                let needsUpdate = false;
                                if (ofp.finalized === undefined) { ofp.finalized = false; needsUpdate = true; }
                                if (ofp.loggedPdfData === undefined) { ofp.loggedPdfData = null; needsUpdate = true; }
                                if (needsUpdate) cursor.update(ofp);
                                cursor.continue();
                            }
                        };
                    }
                    if (oldVersion < 5) {
                        const store = tx.objectStore("ofps");
                        if (!store.indexNames.contains("order")) store.createIndex("order", "order", { unique: false });
                    }
                    if (oldVersion < 6) {
                        const store = tx.objectStore("ofps");
                        store.openCursor().onsuccess = (evt) => {
                            const cursor = evt.target.result;
                            if (cursor) {
                                const ofp = cursor.value;
                                let needsUpdate = false;
                                if (ofp.tripTime === undefined) { ofp.tripTime = ''; needsUpdate = true; }
                                if (ofp.maxSR === undefined) { ofp.maxSR = ''; needsUpdate = true; }
                                if (needsUpdate) cursor.update(ofp);
                                cursor.continue();
                            }
                        };
                    }
                    if (oldVersion < 7) {
                        const store = tx.objectStore("ofps");
                        store.openCursor().onsuccess = (evt) => {
                            const cursor = evt.target.result;
                            if (cursor) {
                                if (cursor.value.requestNumber === undefined) {
                                    const ofp = cursor.value;
                                    ofp.requestNumber = '';
                                    cursor.update(ofp);
                                }
                                cursor.continue();
                            }
                        };
                    }
                    if (oldVersion < 8 && !db.objectStoreNames.contains("ofp_orders")) {
                        const orderStore = db.createObjectStore("ofp_orders", { keyPath: "id" });
                        tx.objectStore("ofps").openCursor().onsuccess = (evt) => {
                            const cursor = evt.target.result;
                            if (cursor) {
                                orderStore.put({ id: cursor.value.id, order: cursor.value.order || 0 });
                                cursor.continue();
                            }
                        };
                    }
                    if (!db.objectStoreNames.contains("journey_logs")) {
                        db.createObjectStore("journey_logs", { keyPath: "id", autoIncrement: true });
                    }
                };

                request.onsuccess = e => resolve(e.target.result);
                request.onerror = e => reject(e);
            });
        }
        return dbPromise;
    }

    async function getAllOFPMetadata() {
        const db = await getDB();
        if (!db.objectStoreNames.contains('ofps')) return [];

        return new Promise((resolve, reject) => {
            const tx = db.transaction(["ofps", "ofp_orders"], "readonly");
            const ofpsStore = tx.objectStore("ofps");
            const ordersStore = tx.objectStore("ofp_orders");
            
            const metadata = [];
            const orderMap = {};

            ordersStore.getAll().onsuccess = (e) => {
                e.target.result.forEach(o => { orderMap[o.id] = o.order; });
                
                // Use a cursor to strip Blobs instantly before they accumulate in RAM
                const req = ofpsStore.openCursor();
                req.onsuccess = (evt) => {
                    const cursor = evt.target.result;
                    if (cursor) {
                        const { data, loggedPdfData, userWaypoints, userInputs, ...rest } = cursor.value;
                        rest.order = orderMap[rest.id] || 0;
                        metadata.push(rest);
                        cursor.continue();
                    } else {
                        metadata.sort((a, b) => a.order - b.order);
                        resolve(metadata);
                    }
                };
                req.onerror = (err) => reject(err);
            };
        });
    }

    async function saveOFPToDB(fileBlob, metadata, activate = true) {
        const db = await getDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(["ofps", "ofp_orders"], "readwrite");
            const ofpsStore = tx.objectStore("ofps");
            const ordersStore = tx.objectStore("ofp_orders");

            ordersStore.getAll().onsuccess = (e) => {
                const orders = e.target.result;
                const nextOrder = (orders.length > 0 ? Math.max(...orders.map(o => o.order || 0)) : 0) + 1;

                // O(1) Active Toggling: Only update the exact ID that was previously active
                if (activate) {
                    const prevActiveId = localStorage.getItem('activeOFPId');
                    if (prevActiveId) {
                        const prevReq = ofpsStore.get(Number(prevActiveId));
                        prevReq.onsuccess = () => {
                            if (prevReq.result) {
                                prevReq.result.isActive = false;
                                ofpsStore.put(prevReq.result);
                            }
                        };
                    }
                }

                const ofpRecord = {
                    ...metadata,
                    data: fileBlob,
                    loggedPdfData: null,
                    finalized: false,
                    isActive: activate,
                    order: nextOrder,
                    uploadTime: new Date().toISOString(),
                    fileName: fileBlob.name || "Unknown",
                    tripTime: metadata.tripTime || '',
                    maxSR: metadata.maxSR || '',
                    requestNumber: metadata.requestNumber || ''
                };

                const addReq = ofpsStore.add(ofpRecord);
                addReq.onsuccess = (evt) => {
                    const newId = evt.target.result;
                    ordersStore.put({ id: newId, order: nextOrder });
                    if (activate) localStorage.setItem('activeOFPId', newId);
                    
                    tx.oncomplete = () => resolve(newId);
                };
                addReq.onerror = (err) => reject(err.target.error);
            };
            tx.onerror = (err) => reject(err.target.error);
        });
    }

    async function emergencySaveOFP(blob, metadata, existingOFP = null) {
        const results = { pdfSaved: false, ofpsRecordCreated: false, recordId: null };

        try {
            await savePdfToDB(blob);
            results.pdfSaved = true;
        } catch (e) { console.error('Emergency PDF save failed', e); }

        try {
            const minimalMetadata = {
                flight: metadata.flight || 'N/A', date: metadata.date || 'N/A',
                departure: metadata.departure || 'N/A', destination: metadata.destination || 'N/A',
                tripTime: metadata.tripTime || '', maxSR: metadata.maxSR || '', requestNumber: metadata.requestNumber || ''
            };

            if (existingOFP?.id) {
                await updateOFP(existingOFP.id, {
                    ...minimalMetadata, data: null, loggedPdfData: null,
                    finalized: false, isActive: existingOFP.isActive || false,
                    order: existingOFP.order, uploadTime: new Date().toISOString(), fileName: blob.name || "Unknown"
                });
                results.recordId = existingOFP.id;
                results.ofpsRecordCreated = true;
            } else {
                const db = await getDB();
                const tx = db.transaction("ofps", "readwrite");
                const store = tx.objectStore("ofps");
                
                const maxOrder = await new Promise(res => {
                    const req = store.index("order").openCursor(null, "prev");
                    req.onsuccess = (e) => res(e.target.result ? e.target.result.value.order : 0);
                });

                const addReq = store.add({
                    ...minimalMetadata, data: null, loggedPdfData: null,
                    finalized: false, isActive: false, order: maxOrder + 1,
                    uploadTime: new Date().toISOString(), fileName: blob.name || "Unknown"
                });

                await new Promise((res, rej) => {
                    addReq.onsuccess = (e) => { results.recordId = e.target.result; results.ofpsRecordCreated = true; res(); };
                    addReq.onerror = (e) => rej(e.target.error);
                    tx.oncomplete = res;
                });
            }
        } catch (e2) { console.error('Emergency record update failed', e2); }

        return results;
    }

    async function getCachedOFPs(force = false) {
        if (force || !ofpCache || Date.now() - cacheTime > CACHE_TTL) {
            ofpCache = await getAllOFPMetadata(); 
            cacheTime = Date.now();
        }
        return ofpCache;
    }

    async function updateOFP(id, updates) {
        const db = await getDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction("ofps", "readwrite");
            const store = tx.objectStore("ofps");

            const getReq = store.get(Number(id));
            getReq.onsuccess = () => {
                if (!getReq.result) return reject(new Error("OFP not found"));
                const putReq = store.put(Object.assign(getReq.result, updates));
                putReq.onerror = (e) => reject(e.target.error);
                tx.oncomplete = () => resolve(getReq.result);
            };
            getReq.onerror = (e) => reject(e.target.error);
        });
    }

    async function getActiveOFPFromDB() {
        const activeId = localStorage.getItem('activeOFPId');
        return activeId ? getOFPById(Number(activeId)) : null;
    }

    async function findOFPByFlightAndDate(flight, date) {
        if (!flight || !date || flight === 'N/A' || date === 'N/A') return null;
        const db = await getDB();
        return new Promise((resolve, reject) => {
            const req = db.transaction("ofps", "readonly").objectStore("ofps").index("flight").getAll(IDBKeyRange.only(String(flight)));
            req.onsuccess = () => resolve(req.result.find(ofp => ofp.date === date) || null);
            req.onerror = (e) => reject(e);
        });
    }

    async function deleteOFPFromDB(id) {
        const db = await getDB();
        const numericId = Number(id);
        const stores = ['ofps', 'ofp_orders'];
        if (db.objectStoreNames.contains('ofp_user_data')) stores.push('ofp_user_data');

        return new Promise((resolve, reject) => {
            const tx = db.transaction(stores, "readwrite");
            stores.forEach(s => tx.objectStore(s).delete(numericId));
            
            tx.oncomplete = () => {
                if (localStorage.getItem('activeOFPId') === String(numericId)) localStorage.removeItem('activeOFPId');
                resolve();
            };
            tx.onerror = (e) => reject(e.target.error);
        });
    }

    async function checkPdfInDB() {
        try {
            const db = await getDB();
            return new Promise(res => {
                const req = db.transaction("files", "readonly").objectStore("files").get("currentOFP");
                req.onsuccess = () => res(!!req.result);
                req.onerror = () => res(false);
            });
        } catch { return false; }
    }

    async function savePdfToDB(fileBlob) {
        const db = await getDB();
        return new Promise((res, rej) => {
            const tx = db.transaction("files", "readwrite");
            tx.objectStore("files").put(fileBlob, "currentOFP");
            tx.oncomplete = res;
            tx.onerror = () => rej(tx.error);
        });
    }

    async function loadPdfFromDB() {
        const db = await getDB();
        return new Promise(res => {
            const req = db.transaction("files", "readonly").objectStore("files").get("currentOFP");
            req.onsuccess = () => res(req.result);
            req.onerror = () => res(null);
        });
    }

    async function clearPdfDB() {
        const db = await getDB();
        db.transaction("files", "readwrite").objectStore("files").delete("currentOFP");
    }

    async function saveOFPUserData(ofpId, userWaypoints, userInputs) {
        const db = await getDB();
        if (!db.objectStoreNames.contains('ofp_user_data')) return;
        return new Promise((res, rej) => {
            const tx = db.transaction("ofp_user_data", "readwrite");
            tx.objectStore("ofp_user_data").put({ ofpId, userWaypoints, userInputs });
            tx.oncomplete = res;
            tx.onerror = (e) => rej(e.target.error);
        });
    }

    async function loadOFPUserData(ofpId) {
        const db = await getDB();
        if (!db.objectStoreNames.contains('ofp_user_data')) return { userWaypoints: [], userInputs: {} };
        return new Promise((res, rej) => {
            const req = db.transaction("ofp_user_data", "readonly").objectStore("ofp_user_data").get(ofpId);
            req.onsuccess = () => res(req.result || { userWaypoints: [], userInputs: {} });
            req.onerror = (e) => rej(e.target.error);
        });
    }

    async function saveJourneyLog(pdfBlob, metadata) {
        const db = await getDB();
        return new Promise((res, rej) => {
            const tx = db.transaction("journey_logs", "readwrite");
            const req = tx.objectStore("journey_logs").add({ ...metadata, data: pdfBlob, finalizedAt: new Date().toISOString() });
            req.onsuccess = () => res(req.result);
            req.onerror = (e) => rej(e.target.error);
        });
    }

    async function getAllJourneyLogs() {
        const db = await getDB();
        return new Promise((res, rej) => {
            const req = db.transaction("journey_logs", "readonly").objectStore("journey_logs").getAll();
            req.onsuccess = () => res(req.result);
            req.onerror = () => rej(req.error);
        });
    }

    window.deleteJourneyLog = async function(id) {
        try {
            const db = await getDB();
            await new Promise((res, rej) => {
                const req = db.transaction("journey_logs", "readwrite").objectStore("journey_logs").delete(id);
                req.onsuccess = res;
                req.onerror = (e) => rej(e.target.error);
            });
            if (typeof showToast !== 'undefined') showToast('Journey log deleted', 'success');
            
            const container = document.getElementById('journey-table-container');
            if (container && !container.hidden && typeof renderJourneyLogTable === 'function') await renderJourneyLogTable();
        } catch (error) {
            console.error('Error deleting journey log:', error);
        }
    };

    window.downloadSavedJourneyLog = async function(id) {
        try {
            const db = await getDB();
            const req = db.transaction("journey_logs", "readonly").objectStore("journey_logs").get(id);
            req.onsuccess = () => {
                const log = req.result;
                if (log && log.data) {
                    const url = URL.createObjectURL(log.data);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `JOURNEY_LOG_${log.flight || 'unknown'}_${log.date || 'nodate'}.pdf`;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    
                    // Prevent Memory Leaks via proper setTimeout revocation
                    setTimeout(() => URL.revokeObjectURL(url), 100);
                    if (typeof showToast !== 'undefined') showToast("Journey log downloaded", 'success');
                } else {
                    if (typeof showToast !== 'undefined') showToast("No data found", 'error');
                }
            };
        } catch (error) {
            console.error("Error downloading journey log:", error);
        }
    };

    async function saveJourneyTemplateToDB(fileBlob) {
        const db = await getDB();
        return new Promise((res, rej) => {
            const tx = db.transaction("files", "readwrite");
            tx.objectStore("files").put(fileBlob, "journeyTemplate");
            tx.oncomplete = res;
            tx.onerror = (e) => rej(e.target.error);
        });
    }

    async function loadJourneyTemplateFromDB() {
        const db = await getDB();
        return new Promise(res => {
            const req = db.transaction("files", "readonly").objectStore("files").get("journeyTemplate");
            req.onsuccess = () => res(req.result || null);
            req.onerror = () => res(null);
        });
    }

    async function deleteJourneyTemplateFromDB() {
        const db = await getDB();
        return new Promise((res, rej) => {
            const tx = db.transaction("files", "readwrite");
            tx.objectStore("files").delete("journeyTemplate");
            tx.oncomplete = res;
            tx.onerror = rej;
        });
    }

// ==========================================
// 15. DEBOUNCED FUNCTION INSTANCES
// ==========================================

    const debouncedSave = debounce(saveState, SAVE_STATE_DEBOUNCE);
    const debouncedFullRecalc = debounce(() => {
        runFlightLogCalculations();
        syncLastWaypoint();
    }, 300);
    const debouncedSyncLastWaypoint = debounce(syncLastWaypoint, 300);
    const debouncedUpdateCruiseLevel = debounce(updateCruiseLevelForJourneyLog, 300);

// ==========================================
// 16. SETTINGS
// ==========================================
    
    async function calculateStorageUsage() {
        try {
            // High-speed reduction of LocalStorage size
            let bytes = Object.entries(localStorage).reduce((acc, [k, v]) => acc + k.length + (v?.length || 0), 0);

            // Fetch IndexedDB size without blocking
            if ('indexedDB' in window) {
                try {
                    const db = await getDB();
                    if (db.objectStoreNames.contains('files')) {
                        const dbBytes = await new Promise(res => {
                            const req = db.transaction("files", "readonly").objectStore("files").get("currentOFP");
                            req.onsuccess = () => res(req.result?.size || 0);
                            req.onerror = () => res(0);
                        });
                        bytes += dbBytes;
                    }
                } catch (e) { /* Ignore DB read errors to allow LocalStorage calc to render */ }
            }

            const storageEl = document.getElementById('settings-storage');
            if (storageEl) {
                const mb = bytes / 1048576; // 1024 * 1024
                storageEl.textContent = mb >= 1 ? `${mb.toFixed(2)} MB` : `${(bytes / 1024).toFixed(1)} KB`;
            }
        } catch (error) {
            console.error('Failed to calculate storage:', error);
            const storageEl = document.getElementById('settings-storage');
            if (storageEl) storageEl.textContent = 'Error';
        }
    }

    function initializeSettingsTab() {
        // Fast dictionary mapping for button bindings
        const binds = {
            'btn-change-pin': typeof changePIN !== 'undefined' ? changePIN : null,
            'btn-view-audit': typeof viewAuditLog !== 'undefined' ? viewAuditLog : null,
            'btn-export-data': typeof exportAllData !== 'undefined' ? exportAllData : null,
            'btn-factory-reset': typeof confirmFactoryReset !== 'undefined' ? confirmFactoryReset : null,
            'btn-recover-data': typeof recoverLostData !== 'undefined' ? recoverLostData : null,
            'btn-release-notes': typeof showReleaseNotes !== 'undefined' ? showReleaseNotes : null,
        };
        
        Object.entries(binds).forEach(([id, handler]) => {
            if (handler) document.getElementById(id)?.addEventListener('click', handler);
        });
        
        // Auto-save triggers
        ['auto-lock-time', 'pdf-quality', 'hide-all-duty'].forEach(id => {
            document.getElementById(id)?.addEventListener('change', saveSettings);
        });

        // Special ATIS Mode trigger
        document.getElementById('atis-input-mode')?.addEventListener('change', (e) => {
            if (typeof applyInputMode === 'function') applyInputMode(e.target.value);
            saveSettings();
        });
    }

    async function initializeSettings() {
        initializeSettingsTab();
        loadSettings();
        
        // Render UI updates safely
        const versionEl = document.getElementById('settings-version');
        const updatedEl = document.getElementById('settings-updated');
        
        if (versionEl && typeof APP_VERSION !== 'undefined') versionEl.textContent = `v${APP_VERSION}`;
        if (updatedEl) updatedEl.textContent = new Date().toLocaleDateString();
        
        // Calculate storage off the main thread
        setTimeout(calculateStorageUsage, 1000);
    }

    function loadSettings() {
        try {
            // 1. Restore Tokens First
            const tokenIn = document.getElementById('skyplan_token');
            const refreshIn = document.getElementById('skyplan_refresh_token');
            if (tokenIn) tokenIn.value = localStorage.getItem('skyplan_token') || '';
            if (refreshIn) refreshIn.value = localStorage.getItem('skyplan_refresh_token') || '';

            // 2. Restore Standard Settings
            const settings = JSON.parse(localStorage.getItem('efb_settings') || '{}');
            
            const autoLock = document.getElementById('auto-lock-time');
            const pdfQual = document.getElementById('pdf-quality');
            const hideDuty = document.getElementById('hide-all-duty');
            const atisMode = document.getElementById('atis-input-mode');

            if (autoLock && settings.autoLockTime) autoLock.value = settings.autoLockTime;
            if (pdfQual && settings.pdfQuality) pdfQual.value = settings.pdfQuality;
            if (hideDuty) hideDuty.checked = settings.hideAllDuty === true;

            if (atisMode) {
                const mode = settings.atisInputMode || 'typing';
                atisMode.value = mode;
                if (typeof applyInputMode === 'function') applyInputMode(mode);
            }
        } catch (error) {
            console.error('Failed to load settings:', error);
        }
    }

    function saveSettings() {
        const autoLockVal = document.getElementById('auto-lock-time')?.value || '15';
        
        const settings = {
            autoLockTime: autoLockVal,
            pdfQuality: document.getElementById('pdf-quality')?.value || '2.0',
            hideAllDuty: document.getElementById('hide-all-duty')?.checked || false,
            atisInputMode: document.getElementById('atis-input-mode')?.value || 'typing',
            lastSaved: new Date().toISOString()
        };

        // Persistent Authentication Logic
        if (typeof PERSIST_AUTH_KEY !== 'undefined') {
            if (autoLockVal === "0" && sessionStorage.getItem('efb_authenticated') === 'true') {
                localStorage.setItem(PERSIST_AUTH_KEY, 'true');
            } else {
                localStorage.removeItem(PERSIST_AUTH_KEY);
            }
        }

        localStorage.setItem('efb_settings', JSON.stringify(settings));

        // Token Management
        const tokenVal = document.getElementById('skyplan_token')?.value.trim();
        const refreshVal = document.getElementById('skyplan_refresh_token')?.value.trim();

        if (tokenVal) {
            localStorage.setItem('skyplan_token', tokenVal);
            try {
                const decoded = typeof decodeJWT === 'function' ? decodeJWT(tokenVal) : null;
                if (decoded?.preferred_username) localStorage.setItem('efb_user', decoded.preferred_username);
            } catch (err) { /* Silent fail if invalid token */ }
        } else {
            localStorage.removeItem('skyplan_token');
            localStorage.removeItem('efb_user');
        }

        if (refreshVal) {
            localStorage.setItem('skyplan_refresh_token', refreshVal);
        } else {
            localStorage.removeItem('skyplan_refresh_token');
        }

        if (sessionStorage.getItem('efb_authenticated') === 'true' && typeof resetAutoLockTimer === 'function') {
            resetAutoLockTimer();
        }
        
        if (typeof showToast !== 'undefined') showToast('Settings saved successfully');
    }

    // Fast SemVer (Semantic Versioning) array comparator
    function isNewerVersion(latest, current) {
        const l = latest.split('.').map(Number);
        const c = current.split('.').map(Number);
        const maxLen = Math.max(l.length, c.length);
        
        for (let i = 0; i < maxLen; i++) {
            const lVal = l[i] || 0;
            const cVal = c[i] || 0;
            if (lVal > cVal) return true;  // Instant exit if newer
            if (lVal < cVal) return false; // Instant exit if older
        }
        return false; // Exactly the same
    }

// ==========================================
// 17. EVENT LISTENERS
// ==========================================

    window.addEventListener('DOMContentLoaded', function() {
        // 1. Initialize UI Defaults
        pdfFallbackElement = document.getElementById('pdf-fallback');
        if (typeof setOFPLoadedState === 'function') setOFPLoadedState(!!window.ofpPdfBytes);
        
        // 2. High-Speed Drag & Drop Overlay
        const overlay = document.getElementById('upload-overlay');
        const ofpFileInput = document.getElementById('ofp-file-in');
        
        if (overlay && ofpFileInput) {
            const preventDefaults = e => { e.preventDefault(); e.stopPropagation(); };
            ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(evt => overlay.addEventListener(evt, preventDefaults));
            
            ['dragenter', 'dragover'].forEach(evt => overlay.addEventListener(evt, () => overlay.style.background = 'rgba(0, 132, 255, 0.3)'));
            ['dragleave', 'drop'].forEach(evt => overlay.addEventListener(evt, () => overlay.style.background = 'rgba(0, 0, 0, 0.9)'));
            
            overlay.addEventListener('drop', (e) => {
                if (e.dataTransfer.files.length > 0) {
                    ofpFileInput.files = e.dataTransfer.files;
                    ofpFileInput.dispatchEvent(new Event('change'));
                }
            });
        }
        
        // 3. Fast Theme Initialization
        const savedTheme = localStorage.getItem('data-theme') || 'light';
        document.documentElement.setAttribute('data-theme', savedTheme);
        const themeButton = document.querySelector('.theme-toggle');
        if (themeButton) themeButton.textContent = savedTheme === 'dark' ? 'Day Mode' : 'Night Mode';
        
        // 4. Initialize Core Modules
        if (typeof initializeTabNavigation === 'function') initializeTabNavigation();
        if (typeof updateUploadButtonVisibility === 'function') updateUploadButtonVisibility();
        if (typeof addTimeInputMasks === 'function') addTimeInputMasks();
        
        // 5. Initialize Main Drawing Pad
        setTimeout(() => {
            if (typeof initPad === 'function') {
                initPad('main');
                if (typeof pads !== 'undefined' && pads.main?.pad) {
                    pads.main.pad.onEnd = () => typeof debouncedSave === 'function' && debouncedSave();
                    if (typeof savedSignatureData !== 'undefined' && savedSignatureData) {
                        pads.main.pad.fromDataURL(savedSignatureData, { ratio: pads.main.lastRatio });
                    }
                }
            }
        }, 100);

        // 6. Bind Canvas Clear Buttons
        document.getElementById('clear-atis-btn')?.addEventListener('click', () => typeof clearPad === 'function' && clearPad('atis'));
        document.getElementById('clear-atc-btn')?.addEventListener('click', () => typeof clearPad === 'function' && clearPad('atc'));
    
        // 7. Token Listeners (Dynamic Extraction)
        const tokenInput = document.getElementById('input-token');
        if (tokenInput) {
            tokenInput.value = localStorage.getItem('skyplan_token') || '';
            tokenInput.addEventListener('input', (e) => {
                const newToken = e.target.value.trim();
                if (newToken) {
                    localStorage.setItem('skyplan_token', newToken);
                    try {
                        const decoded = typeof decodeJWT === 'function' ? decodeJWT(newToken) : null;
                        if (decoded?.preferred_username) {
                            localStorage.setItem('efb_user', decoded.preferred_username);
                        }
                    } catch (err) { console.warn("Could not extract username from token."); }
                } else {
                    localStorage.removeItem('skyplan_token');
                    localStorage.removeItem('efb_user');
                }
            });
        }

        const refreshTokenInput = document.getElementById('refresh-token');
        if (refreshTokenInput) {
            refreshTokenInput.value = localStorage.getItem('skyplan_refresh_token') || '';
            refreshTokenInput.addEventListener('input', (e) => {
                const newRef = e.target.value.trim();
                newRef ? localStorage.setItem('skyplan_refresh_token', newRef) : localStorage.removeItem('skyplan_refresh_token');
            });
        }

        // 8. Debounced NOTAM Filter (Prevents UI freezing)
        document.getElementById('notam-filter')?.addEventListener('input', typeof debounce === 'function' ? debounce(function() {
            if (!window.notamFullAlerts) return;
            const filterText = this.value.toLowerCase().trim();
            
            if (filterText === '') {
                renderNotamsWXTable(window.notamFullAlerts);
            } else {
                const filtered = window.notamFullAlerts.filter(a => 
                    (a.airport || '').toLowerCase().includes(filterText) || 
                    (a.message || '').toLowerCase().includes(filterText) || 
                    (a.type || '').toLowerCase().includes(filterText)
                );
                renderNotamsWXTable(filtered);
            }
        }, 250) : function() {}); // Fallback if debounce missing

        // 9. High-Speed Popups for ATIS/ATC
        const isTypingMode = () => document.body.getAttribute('data-atis-mode') !== 'writing';

        const atisField = document.getElementById('front-atis');
        if (atisField) {
            atisField.addEventListener('focus', function(e) {
                if (isTypingMode()) {
                    e.preventDefault();
                    atisField.blur();
                    if (typeof showAtisPopup === 'function') showAtisPopup();
                }
            });
        }

        const atcField = document.getElementById('front-atc');
        if (atcField) {
            atcField.addEventListener('focus', function(e) {
                if (isTypingMode()) {
                    e.preventDefault();
                    atcField.blur();
                    if (typeof showClearancePopup === 'function') showClearancePopup();
                }
            });
        }

        // 10. Final Binds & State Load
        document.getElementById('btn-send-tripinfo')?.addEventListener('click', typeof sendTripInfo === 'function' ? sendTripInfo : null);

        if (sessionStorage.getItem('efb_authenticated') === 'true') {
            if (typeof setupActivityTracking === 'function') setupActivityTracking();
            if (typeof resetAutoLockTimer === 'function') resetAutoLockTimer();
        }
        
        if (typeof loadState === 'function') loadState();
    });

    // --- GLOBAL LIFECYCLE EVENTS ---

    // Prevent redundant simultaneous saves
    let isSavingOnExit = false;
    const triggerExitSave = () => {
        if (isSavingOnExit) return;
        isSavingOnExit = true;
        if (typeof debouncedSave !== 'undefined' && debouncedSave.cancel) debouncedSave.cancel();
        if (typeof saveState === 'function') saveState();
        setTimeout(() => isSavingOnExit = false, 500);
    };

    window.addEventListener('beforeunload', triggerExitSave);
    window.addEventListener('pagehide', triggerExitSave);
    
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'hidden') triggerExitSave();
    });

    // Debounced Resize to prevent canvas stretching & CPU overload during rotation
    window.addEventListener('resize', typeof debounce === 'function' ? debounce(() => {
        if (typeof resizePad === 'function') {
            resizePad('main');
            if (typeof currentAtisInputMode !== 'undefined' && currentAtisInputMode === 'writing') {
                resizePad('atis');
                resizePad('atc');
            }
        }
    }, 200) : () => {});

// ==========================================
// ATIS Structured Popup
// ==========================================

function showAtisPopup() {
    const bodyHTML = `
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px 15px;">

            <!-- Column 1 -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim);">Info Letter</label>
                <input type="text" id="atis-info" maxlength="1" placeholder="A" 
                       style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; margin-top: 2px; box-sizing: border-box;">
            </div>

            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim);">Wind (dir/spd/gust)</label>
                <input type="tel" id="atis-wind" placeholder="240/5" maxlength="9"
                    style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; margin-top: 2px; box-sizing: border-box;">
            </div>

            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Visibility</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="atis-vis" maxlength="4" placeholder="10KM" value="10"
                        style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
                </div>
            </div>

            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Cloud</label>
                <div style="margin-top: 2px; display: flex; gap: 6px; flex-wrap: wrap; align-items: center;">
                    <label style="display: flex; align-items: center; gap: 3px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="cloud-few"> FEW
                        <input type="text" id="cloud-few-alt" placeholder="040" maxlength="3" inputmode="numeric" pattern="[0-9]*"
                            style="width: 42px; padding: 4px; border-radius: 4px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 13px; display: none;">
                    </label>
                    <label style="display: flex; align-items: center; gap: 3px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="cloud-sct"> SCT
                        <input type="text" id="cloud-sct-alt" placeholder="040" maxlength="3" inputmode="numeric" pattern="[0-9]*"
                            style="width: 42px; padding: 4px; border-radius: 4px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 13px; display: none;">
                    </label>
                    <label style="display: flex; align-items: center; gap: 3px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="cloud-bkn"> BKN
                        <input type="text" id="cloud-bkn-alt" placeholder="040" maxlength="3" inputmode="numeric" pattern="[0-9]*"
                            style="width: 42px; padding: 4px; border-radius: 4px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 13px; display: none;">
                    </label>
                    <label style="display: flex; align-items: center; gap: 3px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="cloud-ovc"> OVC
                        <input type="text" id="cloud-ovc-alt" placeholder="040" maxlength="3" inputmode="numeric" pattern="[0-9]*"
                            style="width: 42px; padding: 4px; border-radius: 4px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 13px; display: none;">
                    </label>
                </div>
            </div>

            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim);">Temp/Dew</label>
                <input type="tel" id="atis-temp" placeholder="15/10" maxlength="5"
                    style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; margin-top: 2px; box-sizing: border-box;">
            </div>

            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim);">QNH (digits only)</label>
                <input type="tel" id="atis-qnh" maxlength="4" placeholder="1013"
                       style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; margin-top: 2px; box-sizing: border-box;">
            </div>

            <!-- RWY Condition (full width) -->
            <div style="grid-column: 1 / -1;">
                <label style="font-size: 11px; font-weight: 600; color: var(--dim);">RWY Condition</label>
                <select id="atis-rwy-cond" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; margin-top: 2px; box-sizing: border-box;">
                    <option value="DRY" selected>DRY</option>
                    <option value="WET">WET</option>
                    <option value="CONTAMINATED">CONTAMINATED</option>
                </select>
                <div id="atis-cc-wrapper" style="display: none; margin-top: 5px;">
                    <input type="text" id="atis-rwy-cc" placeholder="5/5/5 100/100/100" maxlength="30"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 14px; box-sizing: border-box;">
                </div>
            </div>

            <!-- Sig WX & Remarks row (full width) -->
            <div style="grid-column: 1 / -1; display: flex; gap: 15px; align-items: center; flex-wrap: wrap;">
                <div style="display: flex; gap: 8px; align-items: center;">
                    <span style="font-size: 11px; font-weight: 600; color: var(--dim);">Sig WX</span>
                    <label style="display: flex; align-items: center; gap: 4px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="atis-nsc"> NSC
                    </label>
                    <label style="display: flex; align-items: center; gap: 4px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="atis-ts"> TS
                    </label>
                    <input type="text" id="atis-sigwx-other" placeholder="Other" maxlength="20"
                           style="width: 80px; padding: 6px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 14px;">
                </div>
                <div style="display: flex; gap: 8px; align-items: center;">
                    <span style="font-size: 11px; font-weight: 600; color: var(--dim);">Remarks</span>
                    <label style="display: flex; align-items: center; gap: 4px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="atis-nosig"> NOSIG
                    </label>
                    <label style="display: flex; align-items: center; gap: 4px; font-size: 13px; cursor: pointer;">
                        <input type="checkbox" id="atis-birds"> BIRDS
                    </label>
                    <input type="text" id="atis-remarks-other" placeholder="Other" maxlength="50"
                           style="width: 110px; padding: 6px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 14px;">
                </div>
            </div>
        </div>
    `;

    const modalPromise = createModal({
        title: 'ATIS',
        icon: '📡',
        type: 'info',
        confirmText: 'Done',
        cancelText: 'Cancel',
        centered: false,
        compact: true,
        maxWidth: '600px',
        bodyHTML: bodyHTML,
        onConfirm: () => {
            const parts = [];

            const info = document.getElementById('atis-info')?.value.trim().toUpperCase();
            if (info) parts.push(info);

            const wind = document.getElementById('atis-wind')?.value.trim();
            if (wind) parts.push(wind);

            const vis = document.getElementById('atis-vis')?.value.trim();
            if (vis) parts.push(vis);

            // Sig WX
            const nsc = document.getElementById('atis-nsc')?.checked;
            const ts = document.getElementById('atis-ts')?.checked;
            const otherSig = document.getElementById('atis-sigwx-other')?.value.trim().toUpperCase();
            if (nsc) parts.push('NSC');
            if (ts) parts.push('TS');
            if (otherSig) parts.push(otherSig);

            // Cloud
            const cloudTypes = ['FEW', 'SCT', 'BKN', 'OVC'];
            cloudTypes.forEach(type => {
                const cb = document.getElementById(`cloud-${type.toLowerCase()}`);
                const altInput = document.getElementById(`cloud-${type.toLowerCase()}-alt`);
                if (cb && cb.checked && altInput && altInput.value.trim() !== '') {
                    const alt = altInput.value.trim().padStart(3, '0');
                    parts.push(`${type}${alt}`);
                }
            });

            const temp = document.getElementById('atis-temp')?.value.trim();
            if (temp) parts.push(temp);

            const qnhDigits = document.getElementById('atis-qnh')?.value.trim();
            if (qnhDigits) parts.push('Q' + qnhDigits);

            // RWY Cond
            const rwyCond = document.getElementById('atis-rwy-cond')?.value;
            if (rwyCond === 'DRY') {
                parts.push('DRY');
            } else {
                const cc = document.getElementById('atis-rwy-cc')?.value.trim();
                if (cc) parts.push(rwyCond + ' ' + cc);
                else parts.push(rwyCond);
            }

            // Remarks
            const nosig = document.getElementById('atis-nosig')?.checked;
            const birds = document.getElementById('atis-birds')?.checked;
            const otherRem = document.getElementById('atis-remarks-other')?.value.trim().toUpperCase();
            if (nosig) parts.push('NOSIG');
            if (birds) parts.push('BIRDS');
            if (otherRem) parts.push(otherRem);

            const frontAtis = document.getElementById('front-atis');
            if (frontAtis) {
                frontAtis.value = parts.join(' ');
                frontAtis.dispatchEvent(new Event('input', { bubbles: true }));
            }
        }
    });

    requestAnimationFrame(() => {
        const fieldOrder = [
            'atis-info',
            'atis-wind',
            'atis-vis',
            'atis-temp',
            'atis-qnh'
        ];

        function focusNext(currentId) {
            const idx = fieldOrder.indexOf(currentId);
            if (idx !== -1 && idx < fieldOrder.length - 1) {
                const nextField = document.getElementById(fieldOrder[idx + 1]);
                if (nextField) nextField.focus();
            } else {
                const doneBtn = document.getElementById('modal-confirm');
                if (doneBtn) doneBtn.focus();
            }
        }

        fieldOrder.forEach(id => {
            const el = document.getElementById(id);
            if (!el) return;
            el.addEventListener('input', function() {
                const max = parseInt(this.getAttribute('maxlength'), 10);
                if (max && this.value.length >= max) {
                    focusNext(id);
                }
            });
        });

        const windInput = document.getElementById('atis-wind');
        if (windInput) {
            windInput.addEventListener('input', function() {
                let digits = this.value.replace(/[^\d]/g, '');
                let formatted = '';
                if (digits.length > 0) formatted += digits.slice(0, 3);
                if (digits.length > 3) formatted += '/' + digits.slice(3, 5);
                if (digits.length > 5) formatted += '/' + digits.slice(5, 7);
                this.value = formatted;
            });
        }

        const tempInput = document.getElementById('atis-temp');
        if (tempInput) {
            tempInput.addEventListener('input', function() {
                let val = this.value.replace(/[^\d]/g, '');
                if (val.length > 2) {
                    val = val.slice(0, 2) + '/' + val.slice(2, 4);
                }
                this.value = val;
            });
        }

        const qnhInput = document.getElementById('atis-qnh');
        if (qnhInput) {
            qnhInput.addEventListener('input', function() {
                this.value = this.value.replace(/\D/g, '');
            });
        }

        const rwyCondSelect = document.getElementById('atis-rwy-cond');
        const ccWrapper = document.getElementById('atis-cc-wrapper');
        if (rwyCondSelect && ccWrapper) {
            const toggle = () => {
                ccWrapper.style.display = rwyCondSelect.value !== 'DRY' ? 'block' : 'none';
            };
            rwyCondSelect.addEventListener('change', toggle);
            toggle();
        }

        ['few', 'sct', 'bkn', 'ovc'].forEach(type => {
            const cb = document.getElementById(`cloud-${type}`);
            const alt = document.getElementById(`cloud-${type}-alt`);
            if (cb && alt) {
                cb.addEventListener('change', () => {
                    alt.style.display = cb.checked ? 'inline-block' : 'none';
                    if (cb.checked) alt.focus();
                });
            }
        });

        const allInputs = Array.from(document.querySelectorAll('#atis-info, #atis-wind, #atis-vis, #atis-temp, #atis-qnh, #atis-sigwx-other, #atis-remarks-other, #atis-rwy-cc'));
        allInputs.forEach((input, idx) => {
            input.addEventListener('keydown', function(e) {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    const next = allInputs[idx + 1];
                    if (next) next.focus();
                    else document.getElementById('modal-confirm')?.focus();
                }
            });
        });

        document.getElementById('atis-info')?.focus();
    });

    return modalPromise;
}

// ==========================================
// CLEARANCE Structured Popup
// ==========================================

function extractFirstWaypoint(routeStr) {
    if (!routeStr) return '';
    const tokens = routeStr.trim().split(/\s+/);
    // Skip tokens that are:
    // - exactly 4 uppercase letters (likely an ICAO airport)
    // - start with '-' (speed/altitude group like -N0440F300)
    // - contain digits only
    // - are a known airway format (letter+digits, e.g., M75)
    for (const token of tokens) {
        const upper = token.toUpperCase();
        // Skip airport codes (exactly 4 letters) if it's the first token
        if (upper === token && /^[A-Z]{4}$/.test(upper)) continue;
        // Skip speed/altitude groups
        if (token.startsWith('-')) continue;
        // Skip all-digit tokens
        if (/^\d+$/.test(token)) continue;
        // Skip airway identifiers (letter followed by digits)
        if (/^[A-Z]\d+$/.test(upper)) continue;
        // Accept anything that looks like a waypoint: 2-5 letters
        if (/^[A-Z]{2,5}$/.test(upper)) return upper;
    }
    return '';
}

function showClearancePopup() {
    const dest = (document.getElementById('view-dest')?.innerText || '').trim().toUpperCase();
    const routeStr = (document.getElementById('view-dest-route')?.innerText || '').trim();
    const firstWpt = extractFirstWaypoint(routeStr);

    const bodyHTML = `
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px 15px;">

            <!-- Cleared to -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Cleared to</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="clr-dest" maxlength="4" value="${dest}"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px;">
                </div>
            </div>

            <!-- Via (FPLN route checkbox) -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Via</label>
                <div style="margin-top: 2px; display: flex; align-items: center; height: 36px;">
                    <label style="display: flex; align-items: center; gap: 6px; font-size: 14px;">
                        <input type="checkbox" id="clr-fpln" checked> FPLN route
                    </label>
                </div>
            </div>

            <!-- SID -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">SID</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="clr-sid" maxlength="10" value="${firstWpt}"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px;">
                </div>
            </div>

            <!-- Runway (NEW) -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Runway</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="clr-rwy" maxlength="2" inputmode="numeric" pattern="[0-9]*" placeholder="04"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px;">
                </div>
            </div>

            <!-- Climb initially -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Climb initially</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="clr-climb" maxlength="5" inputmode="numeric" pattern="[0-9]*" placeholder="5000"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px;">
                </div>
            </div>

            <!-- Squawk -->
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Squawk</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="clr-squawk" maxlength="4" inputmode="numeric" pattern="[0-9]*" placeholder="1234"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px;">
                </div>
            </div>

            <!-- Remarks (full width) -->
            <div style="grid-column: 1 / -1;">
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Remarks</label>
                <div style="margin-top: 2px;">
                    <input type="text" id="clr-remarks" maxlength="100" placeholder="Any additional instructions"
                           style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px;">
                </div>
            </div>
        </div>
    `;

    const modalPromise = createModal({
        title: 'ATC Clearance',
        icon: '📡',
        type: 'info',
        confirmText: 'Done',
        cancelText: 'Cancel',
        centered: false,
        compact: true,
        maxWidth: '600px',
        bodyHTML: bodyHTML,
        onConfirm: () => {
            const parts = [];

            const dest = document.getElementById('clr-dest')?.value.trim().toUpperCase();
            if (dest) parts.push('Cleared to ' + dest);

            if (document.getElementById('clr-fpln')?.checked) {
                parts.push('via FPLN route');
            }

            const sid = document.getElementById('clr-sid')?.value.trim().toUpperCase();
            if (sid) parts.push('SID ' + sid);

            const rwy = document.getElementById('clr-rwy')?.value.trim();
            if (rwy) parts.push('RWY ' + rwy);

            const climb = document.getElementById('clr-climb')?.value.trim();
            if (climb) parts.push('climb initially ' + climb + 'ft');

            const squawk = document.getElementById('clr-squawk')?.value.trim();
            if (squawk) parts.push('squawk ' + squawk);

            const remarks = document.getElementById('clr-remarks')?.value.trim();
            if (remarks) parts.push(remarks);

            document.getElementById('front-atc').value = parts.join(', ');
        }
    });

    // Dynamic behaviour
    requestAnimationFrame(() => {
        // Digits only for climb and squawk and runway
        const climbInput = document.getElementById('clr-climb');
        if (climbInput) {
            climbInput.addEventListener('input', function() {
                this.value = this.value.replace(/\D/g, '');
            });
        }
        const squawkInput = document.getElementById('clr-squawk');
        if (squawkInput) {
            squawkInput.addEventListener('input', function() {
                this.value = this.value.replace(/\D/g, '');
            });
        }
        const rwyInput = document.getElementById('clr-rwy');
        if (rwyInput) {
            rwyInput.addEventListener('input', function() {
                this.value = this.value.replace(/\D/g, '').slice(0,2);
            });
        }

        // Auto‑advance field order (including new runway)
        const fieldOrder = [
            'clr-dest',
            'clr-sid',
            'clr-rwy',
            'clr-climb',
            'clr-squawk',
            'clr-remarks'
        ];
        const allInputs = Array.from(document.querySelectorAll(
            '#clr-dest, #clr-sid, #clr-rwy, #clr-climb, #clr-squawk, #clr-remarks'
        ));

        // Enter key
        allInputs.forEach((input, idx) => {
            input.addEventListener('keydown', function(e) {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    const next = allInputs[idx + 1];
                    if (next) next.focus();
                    else document.getElementById('modal-confirm')?.focus();
                }
            });
        });

        // Auto‑advance when maxlength reached
        fieldOrder.forEach(id => {
            const el = document.getElementById(id);
            if (!el) return;
            el.addEventListener('input', function() {
                const max = parseInt(this.getAttribute('maxlength'), 10);
                if (max && this.value.length >= max) {
                    const idx = fieldOrder.indexOf(id);
                    const nextId = fieldOrder[idx + 1];
                    if (nextId) {
                        const next = document.getElementById(nextId);
                        if (next) next.focus();
                    } else {
                        document.getElementById('modal-confirm')?.focus();
                    }
                }
            });
        });

        // Focus first field
        document.getElementById('clr-dest')?.focus();
    });

    return modalPromise;
}

// ==========================================
// Aircraft Defects (ADD / CDD)
// ==========================================

window.fetchAircraftDefects = async function(tailNumber) {
    if (!tailNumber || tailNumber === '-' || tailNumber === 'TBA') {
        renderADDTable([], tailNumber || '-');
        return [];
    }

    const cleanTail = tailNumber.trim().toUpperCase();
    const cacheKey = `add_cache_${cleanTail}`;
    const tailEl = document.getElementById('add-tail-number');
    if (tailEl) tailEl.textContent = cleanTail;

    // 1. Try reading saved defects from local cache first
    let cachedDefects = null;
    try {
        const rawCache = localStorage.getItem(cacheKey);
        if (rawCache) cachedDefects = JSON.parse(rawCache);
    } catch (e) {
        console.warn('Failed to parse cached ADD data', e);
    }

    // 2. Check if device is offline
    if (!navigator.onLine) {
        if (cachedDefects) {
            console.log(`[ADD Offline] Using cached defects for ${cleanTail}`);
            window.currentAircraftADDs = cachedDefects;
            window.currentADDRegistration = cleanTail;
            renderADDTable(cachedDefects, cleanTail, null, true); // true = show offline badge
            return cachedDefects;
        } else {
            renderADDTable([], cleanTail, "Device is offline and no cached ADD data is available.");
            return [];
        }
    }

    // 3. Online: Get valid token
    const token = await getValidSkyplanToken().catch(() => null);
    if (!token) {
        if (cachedDefects) {
            renderADDTable(cachedDefects, cleanTail, null, true);
            return cachedDefects;
        }
        return [];
    }

    try {
        
        const response = await fetch('https://kcskyplanapi.airastana.com/api/v1/defect-reports', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify({ TailNumbers: [cleanTail] })
        }).catch(() => null); // Intercept network failures cleanly

        if (!response || !response.ok) {
            // Fallback to cache on network error
            if (cachedDefects) {
                console.log(`[ADD Fallback] Server error/network drop. Restoring local cache for ${cleanTail}`);
                window.currentAircraftADDs = cachedDefects;
                window.currentADDRegistration = cleanTail;
                renderADDTable(cachedDefects, cleanTail, null, true);
                return cachedDefects;
            }
            throw new Error(response ? `HTTP ${response.status}` : "Network connection error");
        }

        const data = await response.json();
        const defects = data.DefectReports || [];

        // 4. SAVE TO LOCAL STORAGE FOR OFFLINE USE
        try {
            localStorage.setItem(cacheKey, JSON.stringify(defects));
            localStorage.setItem(`add_cache_time_${cleanTail}`, new Date().toISOString());
        } catch (e) {
            console.warn("Could not write ADDs to local storage:", e);
        }

        window.currentAircraftADDs = defects;
        window.currentADDRegistration = cleanTail;

        renderADDTable(defects, cleanTail, null, false);
        return defects;

    } catch (error) {
        if (cachedDefects) {
            window.currentAircraftADDs = cachedDefects;
            window.currentADDRegistration = cleanTail;
            renderADDTable(cachedDefects, cleanTail, null, true);
            return cachedDefects;
        }
        renderADDTable([], cleanTail, error.message);
        return [];
    }
};

function renderADDTable(defects, tailNumber, errorMessage = null, isCached = false) {
    const tbody = document.getElementById('add-tbody');
    const tailEl = document.getElementById('add-tail-number');
    
    if (tailEl) {
        const statusTag = isCached 
            ? ' <span class="badge warning" style="margin-left: 8px; font-size: 11px; padding: 2px 6px;">⚡ OFFLINE CACHE</span>' 
            : '';
        tailEl.innerHTML = `${tailNumber || '-'}${statusTag}`;
    }
    
    if (!tbody) return;

    if (errorMessage) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:var(--error); padding:25px;">Error loading ADDs: ${errorMessage}</td></tr>`;
        return;
    }

    if (!defects || defects.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:var(--dim); padding:25px;">No active ADD / CDD items for ${tailNumber}.</td></tr>`;
        return;
    }

    const formatDate = (dateStr) => {
        if (!dateStr) return '-';
        const d = new Date(dateStr);
        if (isNaN(d.getTime())) return dateStr.split('T')[0];
        const day = String(d.getDate()).padStart(2, '0');
        const month = String(d.getMonth() + 1).padStart(2, '0');
        const year = String(d.getFullYear()).slice(-2);
        return `${day}/${month}/${year}`;
    };

    let html = '';
    defects.forEach(item => {
        const type = item.DefectType || 'ADD';
        const typeClass = type === 'CDD' ? 'badge warning' : 'badge critical';
        const ata = item.Chapter ? `ATA ${item.Chapter}` : '-';
        const mel = item.Mel || item.MelNumber || '-';
        const defectTitle = item.Defect ? `<strong>${item.Defect}:</strong> ` : '';
        const desc = item.Description || '-';
        const deferDate = formatDate(item.DeferDate);
        const dueDate = formatDate(item.DeferToDate);
        const notes = item.DeferNotes || '-';

        html += `
            <tr>
                <td><span class="${typeClass}">${type}</span></td>
                <td style="font-weight: 600; color: var(--accent);">${ata}</td>
                <td style="font-weight: 600;">${mel}</td>
                <td style="word-break: break-word;">${defectTitle}${desc}</td>
                <td style="font-family: monospace; font-size: 13px;">${deferDate}</td>
                <td style="font-family: monospace; font-size: 13px; color: var(--error); font-weight: bold;">${dueDate}</td>
                <td style="word-break: break-word; color: var(--dim); font-size: 13px;">${notes}</td>
            </tr>
        `;
    });

    tbody.innerHTML = html;
}

window.refreshCurrentAircraftADDs = function() {
    const reg = window.currentADDRegistration || (document.getElementById('view-reg')?.innerText || '').trim();
    if (reg && reg !== '-') {
        window.fetchAircraftDefects(reg);
    } else {
        if (typeof showToast === 'function') showToast('No active aircraft registration available.', 'info');
    }
};

// Navigates directly to the ADD sector tab and loads defect reports for the aircraft registration
window.navigateToADDTab = function(tailNumber) {
    if (!tailNumber || tailNumber === 'TBA' || tailNumber === '-') {
        if (typeof showToast === 'function') showToast('No valid aircraft registration available.', 'info');
        return;
    }

    const cleanTail = tailNumber.trim().toUpperCase();

    // Switch tab to 'add'
    const addTabBtn = document.querySelector('.nav-btn[data-tab="add"], .nav-btn[onclick*="add"]');
    if (typeof window.showTab === 'function') {
        window.showTab('add', addTabBtn);
    } else if (addTabBtn) {
        addTabBtn.click();
    }

    // Load defects for the tail number
    if (typeof window.fetchAircraftDefects === 'function') {
        window.fetchAircraftDefects(cleanTail);
    }
};

// ==========================================
// Trip Info
// ==========================================

function convertTripTime(timeStr) {
    if (!timeStr || timeStr === '-') return '00:00';
    const clean = String(timeStr).replace('.', ':').trim();
    const parts = clean.split(':');
    if (parts.length === 2) {
        return `${parts[0].padStart(2, '0')}:${parts[1].padStart(2, '0')}`;
    }
    return clean || '00:00';
}

async function fetchFlightIdFromRoster(flightDateStr, flightNumberRaw, depIcaoRaw) {
    const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken() : null;
    if (!token) {
        console.error('Valid Skyplan token unavailable.');
        return null;
    }

    let employeeId = null;
    try {
        const employee = decodeJWT(token);
        employeeId = employee.employeeid || employee.EmployeeID || employee.employeeId || 
                     employee.nameid || employee.sub || 
                     employee['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'] || null;
    } catch (e) {
        console.warn('Failed to decode JWT for EmployeeID', e);
    }

    // Clean inputs
    const flightDigits = String(flightNumberRaw || '').replace(/\D/g, '');
    const cleanFlightNum = flightDigits ? String(parseInt(flightDigits, 10)) : '';
    const depIcao = String(depIcaoRaw || '').replace(/[^A-Za-z]/g, '').toUpperCase();

    // Local Date Parsing (avoiding UTC timezone shift)
    let baseDate = new Date();
    if (flightDateStr) {
        const parts = String(flightDateStr).split(/[-/.]/);
        if (parts.length === 3) {
            if (parts[0].length === 4) {
                baseDate = new Date(parts[0], parseInt(parts[1], 10) - 1, parts[2]);
            } else if (parts[2].length === 4 || parts[2].length === 2) {
                const yr = parts[2].length === 2 ? `20${parts[2]}` : parts[2];
                baseDate = new Date(yr, parseInt(parts[1], 10) - 1, parts[0]);
            }
        }
    }

    const formatLocalDate = (d) => {
        const yr = d.getFullYear();
        const mo = String(d.getMonth() + 1).padStart(2, '0');
        const dy = String(d.getDate()).padStart(2, '0');
        return `${yr}-${mo}-${dy}`;
    };

    const fromDate = new Date(baseDate);
    fromDate.setDate(fromDate.getDate() - 1);
    const toDate = new Date(baseDate);
    toDate.setDate(toDate.getDate() + 1);

    const payload = {
        EmployeeID: String(employeeId || ''),
        From: formatLocalDate(fromDate),
        To: formatLocalDate(toDate)
    };

    try {
        const resp = await fetch('https://kcskyplanapi.airastana.com/api/v1/crew-roster-flights-details', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify(payload)
        });

        if (!resp.ok) {
            const errText = await resp.text().catch(() => '');
            console.error(`Roster Error (HTTP ${resp.status}):`, errText);
            return null;
        }

        const data = await resp.json();
        const flights = Array.isArray(data.Flights) ? data.Flights : [];

        const allowedCarriers = ['KC', 'KZR', 'AYN', 'FS'];

        const match = flights.find(f => {
            if (!f) return false;
            const carrier = String(f.CarrierCode || '').trim().toUpperCase();
            const rawApiFlt = String(f.FlightNumber || '').replace(/\D/g, '');
            const apiFltNum = rawApiFlt ? String(parseInt(rawApiFlt, 10)) : '';
            
            const apiIcao = String(f.DepartureStationIcaoCode || '').toUpperCase();
            const apiIata = String(f.DepartureStationCode || '').toUpperCase();

            return allowedCarriers.includes(carrier) &&
                   apiFltNum === cleanFlightNum &&
                   (apiIcao === depIcao || apiIata === depIcao);
        });

        return match ? (match.ID || match.id || match.FlightID || null) : null;
    } catch (e) {
        console.error("fetchFlightIdFromRoster exception:", e);
        return null;
    }
}

async function sendTripInfo() {
    const safeToast = (msg, type = 'info') => {
        if (typeof showToast === 'function') showToast(msg, type);
        else if (type === 'error') alert(msg);
    };

    const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken() : null;
    if (!token) {
        safeToast('Missing Skyplan token.', 'error');
        return;
    }

    const flightDateStr = (document.getElementById('view-date')?.innerText || document.getElementById('j-date')?.value || '').trim();
    const flightNumberRaw = (document.getElementById('view-flt')?.innerText || document.getElementById('j-flt')?.value || '').trim();
    const flightNumber = flightNumberRaw.replace(/^[A-Za-z\s]+/i, '');
    const depIcao = (document.getElementById('view-dep')?.innerText || document.getElementById('j-dep')?.value || '').trim();

    let externalFlightId = window.currentExternalFlightId || localStorage.getItem('activeExternalFlightId');

    if (!externalFlightId) {
        safeToast('Fetching flight ID from roster…', 'info');
        externalFlightId = await fetchFlightIdFromRoster(flightDateStr, flightNumber, depIcao);
        
        if (!externalFlightId) {
            safeToast('Could not find flight in roster.', 'error');
            return;
        }
        window.currentExternalFlightId = externalFlightId;
    }

    safeToast('Fetching crew manifest…', 'info');
    const crewInfo = (typeof fetchCrewInfo === 'function') 
        ? await fetchCrewInfo(externalFlightId, token) 
        : null;

    const mtow = parseInt(document.getElementById('view-mtow')?.innerText) || 0;
    const mlw  = parseInt(document.getElementById('view-mlw')?.innerText) || 0;

    const activeFuelData = window.fuelData || (typeof fuelData !== 'undefined' ? fuelData : []);
    const tripItem = activeFuelData.find(i => i.name === 'TRIP');
    const tripTimeRaw = tripItem ? tripItem.time : '';
    const tripTime = convertTripTime(tripTimeRaw);

    const picBlockElem = document.getElementById('view-pic-block');
    let picBlockVal = NaN;
    if (picBlockElem) {
        const rawText = picBlockElem.value !== undefined ? picBlockElem.value : picBlockElem.innerText;
        picBlockVal = parseInt(String(rawText).replace(/\D/g, ''), 10);
    }
    const rampFuel = !isNaN(picBlockVal) && picBlockVal > 0 ? picBlockVal : (window.blockFuelValue || (typeof blockFuelValue !== 'undefined' ? blockFuelValue : 0));

    const taxiItem = activeFuelData.find(i => i.name === 'TAXI');
    const taxiFuel = taxiItem ? parseInt(taxiItem.fuel) || 0 : 0;
    const tripFuel = tripItem ? parseInt(tripItem.fuel) || 0 : 0;
    const takeOffFuel = Math.max(0, rampFuel - taxiFuel);

    const ofpRequest = window.ofpRequestNumber || (typeof ofpRequestNumber !== 'undefined' ? ofpRequestNumber : '') || document.getElementById('j-ofp-req')?.value || '01';
    
    // ── CREW & CAPTAIN RESOLUTION ──
    const members = (crewInfo && Array.isArray(crewInfo.crewData)) ? crewInfo.crewData : (Array.isArray(window.crewData) ? window.crewData : []);
    
    const flightDeckPositions = ['CP', 'CAPT', 'PIC', 'P1', 'FO', 'SIC', 'P2', 'SO'];
    const captainPositions = ['CP', 'CAPT', 'PIC', 'P1'];
    const deadheadPositions = ['DHC', 'DEADHEAD'];

    let defaultCaptain = '';
    let fcCount = 0;
    let ccCount = 0;
    let dhcCount = 0;

    if (members.length > 0) {
        members.forEach(m => {
            const pos = String(m.Position || '').trim().toUpperCase();
            if (deadheadPositions.includes(pos)) {
                dhcCount++;
            } else if (flightDeckPositions.includes(pos)) {
                fcCount++;
                if (captainPositions.includes(pos) && !defaultCaptain) {
                    defaultCaptain = `${m.FirstName || ''} ${m.LastName || ''}`.trim().toUpperCase();
                }
            } else {
                ccCount++;
            }
        });
    }

    // Fallbacks if manifest was empty
    if (!defaultCaptain) defaultCaptain = localStorage.getItem('efb_captain_name') || '';
    if (fcCount === 0) fcCount = parseInt(document.getElementById('j-fc-count')?.value) || 2;
    if (ccCount === 0) ccCount = parseInt(document.getElementById('j-cc-count')?.value) || 4;

    // Extract signature image
    let signBase64 = '';
    try {
        if (typeof pads !== 'undefined' && pads?.main?.pad && !pads.main.pad.isEmpty()) {
            signBase64 = pads.main.pad.toDataURL('image/png').replace(/^data:image\/png;base64,/, '');
        }
    } catch (e) {}

    // Minimal valid 1x1 transparent PNG Base64 fallback
    if (!signBase64) {
        signBase64 = "iVBORw0KGgoAAAANSU5EUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
    }

    const bodyHTML = `
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px 15px;">
            <div style="grid-column: 1 / -1;">
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Captain Name</label>
                <input type="text" id="sp-capt" value="${defaultCaptain}" placeholder="JOHN DOE"
                       style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">MTOW (kg)</label>
                <input type="number" id="sp-mtow" value="${mtow}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">MLW (kg)</label>
                <input type="number" id="sp-mlw" value="${mlw}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Ramp Fuel (kg)</label>
                <input type="number" id="sp-ramp" value="${rampFuel}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Taxi Fuel (kg)</label>
                <input type="number" id="sp-taxi" value="${taxiFuel}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">TakeOff Fuel (kg)</label>
                <input type="number" id="sp-tof" value="${takeOffFuel}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Trip Fuel (kg)</label>
                <input type="number" id="sp-tripfuel" value="${tripFuel}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Trip Time</label>
                <input type="text" id="sp-triptime" value="${tripTime}" placeholder="HH:MM" maxlength="5" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">OFP Request</label>
                <input type="text" id="sp-ofp" value="${ofpRequest}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Flight Crew</label>
                <input type="number" id="sp-fc" value="${fcCount}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
            <div>
                <label style="font-size: 11px; font-weight: 600; color: var(--dim); display: block;">Cabin Crew</label>
                <input type="number" id="sp-cc" value="${ccCount}" style="width: 100%; padding: 8px; border-radius: 6px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 16px; box-sizing: border-box;">
            </div>
        </div>
    `;

    if (typeof createModal !== 'function') {
        alert("createModal service is unavailable.");
        return;
    }

    createModal({
        title: 'Trip Info',
        icon: '✈️',
        type: 'info',
        confirmText: 'Confirm',
        cancelText: 'Cancel',
        centered: false,
        compact: true,
        maxWidth: '600px',
        bodyHTML: bodyHTML,
        onConfirm: async () => {
            const finalCapt = document.getElementById('sp-capt')?.value.trim().toUpperCase() || '';
            const finalMTOW = parseInt(document.getElementById('sp-mtow')?.value) || 0;
            const finalMLW = parseInt(document.getElementById('sp-mlw')?.value) || 0;
            const finalRamp = parseInt(document.getElementById('sp-ramp')?.value) || 0;
            const finalTaxi = parseInt(document.getElementById('sp-taxi')?.value) || 0;
            const finalTOF = parseInt(document.getElementById('sp-tof')?.value) || 0;
            const finalTripF = parseInt(document.getElementById('sp-tripfuel')?.value) || 0;
            const finalTime = document.getElementById('sp-triptime')?.value.trim() || '00:00';
            const finalOFP = document.getElementById('sp-ofp')?.value.trim() || '';
            const finalFC = parseInt(document.getElementById('sp-fc')?.value) || 0;
            const finalCC = parseInt(document.getElementById('sp-cc')?.value) || 0;

            if (finalCapt) {
                try {
                    localStorage.setItem('efb_captain_name', finalCapt);
                } catch (e) {}
            }

            const payload = {
                ExternalFlightID: Number(externalFlightId),
                CaptainFullName: finalCapt,
                MaximumTakeOffWeightKg: finalMTOW,
                MaximumLandingWeightKg: finalMLW,
                TripTimeDuration: finalTime,
                RampFuelKg: finalRamp,
                TaxiFuelKg: finalTaxi,
                TakeOffFuelKg: finalTOF,
                TripFuelKg: finalTripF,
                OperationalFlightPlanRequestNumber: finalOFP,
                DeadheadQuantity: `0/${dhcCount}`,
                CrewQuantity: `${finalFC}/${finalCC}`,
                CaptainCrewQuantity: finalFC,
                OtherCrewQuantity: finalCC,
                CaptainDeadheadQuantity: 0,
                OtherDeadheadQuantity: dhcCount,
                CreatedBy: (() => {
                    let user = localStorage.getItem('efb_user');
                    if (!user) {
                        try {
                            const decoded = decodeJWT(token);
                            user = decoded.preferred_username || decoded.sub || decoded.name;
                        } catch(e) {}
                    }
                    return user || 'unknown_user';
                })(),
                CreatedDateTime: new Date().toISOString(),
                Base64SignImage: signBase64
            };

            safeToast('Sending data to Skyplan...', 'info');

            try {
                const response = await fetch('https://kcskyplanapi.airastana.com/api/v1/trip-info', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': `Bearer ${token}`
                    },
                    body: JSON.stringify(payload)
                });

                if (response.ok) {
                    safeToast('Fuel data sent to Skyplan ✅', 'success');
                } else {
                    const errText = await response.text();
                    throw new Error(`Server error ${response.status}: ${errText}`);
                }
            } catch (error) {
                console.error('Skyplan upload failed:', error);
                safeToast('Failed to send: ' + error.message, 'error');
            }
        }
    });

    // Auto-calculate Takeoff Fuel on Ramp/Taxi change
    setTimeout(() => {
        const rampInput = document.getElementById('sp-ramp');
        const taxiInput = document.getElementById('sp-taxi');
        const tofInput = document.getElementById('sp-tof');

        const updateTOF = () => {
            const r = parseInt(rampInput?.value) || 0;
            const t = parseInt(taxiInput?.value) || 0;
            if (tofInput) tofInput.value = Math.max(0, r - t);
        };

        if (rampInput && taxiInput && tofInput) {
            rampInput.addEventListener('input', updateTOF);
            taxiInput.addEventListener('input', updateTOF);
        }
    }, 50);
}

function decodeJWT(token) {
    if (!token || typeof token !== 'string') return {};
    try {
        const cleanToken = token.trim().replace(/^Bearer\s+/i, '').replace(/^"+|"+$/g, '').trim();
        const parts = cleanToken.split('.');
        if (parts.length !== 3) return {};

        let payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
        const pad = payload.length % 4;
        if (pad) payload += '='.repeat(4 - pad);

        const decodedStr = decodeURIComponent(
            atob(payload)
                .split('')
                .map(c => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
                .join('')
        );
        return JSON.parse(decodedStr);
    } catch (e) {
        console.error('Failed to decode JWT:', e);
        return {};
    }
}

function getDepartureICAO(routeStr) {
    if (!routeStr) return '';
    const tokens = routeStr.trim().split(/\s+/);
    for (const token of tokens) {
        if (/^[A-Z]{4}$/i.test(token)) return token.toUpperCase();
    }
    return '';
}

// ==========================================
// Server connection
// ==========================================
    let tokenModalPromise = null;

    async function savePdfToOfflineCache(flightId, flightNum, dateStr, pdfBytes, isFinalized = false) {
        if (!pdfBytes || pdfBytes.length < 500) return;
        const blob = new Blob([pdfBytes], { type: 'application/pdf' });

        try {
            const cachedOFPs = typeof getCachedOFPs === 'function' ? await getCachedOFPs(true) : [];
            const fDigits = String(flightNum || '').replace(/[^0-9]/g, '').replace(/^0+/, '');
            const fDateStr = String(dateStr || '').replace(/[-/]/g, '');

            // Find existing record in EFB_PDF_DB ofps store
            const localMatch = cachedOFPs.find(o => {
                if (!o) return false;
                const oExtId = String(o.externalFlightId || o.flightId || o.skyplanFlightId || o.extId || o.id || '');
                if (flightId && oExtId && String(flightId) === oExtId) return true;

                const oDigits = String(o.flightNumber || o.flight || '').replace(/[^0-9]/g, '').replace(/^0+/, '');
                const oDateStr = String(o.flightDate || o.date || '').replace(/[-/]/g, '');

                return (fDigits && oDigits && fDigits === oDigits && fDateStr && oDateStr && fDateStr === oDateStr);
            });

            if (localMatch?.id && typeof updateOFP === 'function') {
                // Update existing record in EFB_PDF_DB
                const updates = isFinalized 
                    ? { loggedPdfData: blob, finalized: true } 
                    : { data: blob };
                await updateOFP(localMatch.id, updates);
            } else if (typeof saveOFPToDB === 'function') {
                // Create a new un-activated record in EFB_PDF_DB for offline viewing
                await saveOFPToDB(blob, {
                    flight: flightNum || 'N/A',
                    date: dateStr || 'N/A',
                    externalFlightId: flightId,
                    finalized: isFinalized
                }, false);
            }
        } catch (e) {
            console.warn("[EFB_PDF_DB Cache] Write warning:", e);
        }
    }

    async function getPdfFromOfflineCache(flightId, flightNum, dateStr) {
        try {
            const cachedOFPs = typeof getCachedOFPs === 'function' ? await getCachedOFPs(true) : [];
            const fDigits = String(flightNum || '').replace(/[^0-9]/g, '').replace(/^0+/, '');
            const fDateStr = String(dateStr || '').replace(/[-/]/g, '');

            const localMatch = cachedOFPs.find(o => {
                if (!o) return false;
                const oExtId = String(o.externalFlightId || o.flightId || o.skyplanFlightId || o.extId || o.id || '');
                if (flightId && oExtId && String(flightId) === oExtId) return true;

                const oDigits = String(o.flightNumber || o.flight || '').replace(/[^0-9]/g, '').replace(/^0+/, '');
                const oDateStr = String(o.flightDate || o.date || '').replace(/[-/]/g, '');

                return (fDigits && oDigits && fDigits === oDigits && fDateStr && oDateStr && fDateStr === oDateStr);
            });

            if (localMatch) {
                // Check loggedPdfData (finalized) first, then fallback to data (raw vector PDF)
                const targetBlob = localMatch.loggedPdfData || localMatch.data;
                if (targetBlob && targetBlob.size > 500) {
                    const arrBuf = await targetBlob.arrayBuffer();
                    return { 
                        pdfBytes: new Uint8Array(arrBuf), 
                        isFinalized: Boolean(localMatch.finalized), 
                        isCached: true 
                    };
                }
            }
        } catch (e) {
            console.warn("[EFB_PDF_DB Cache] Read warning:", e);
        }
        return null;
    }

    async function cleanupOldOfflineOFPs(retentionDays = 7) {
        try {
            // Fetch all cached OFPs from EFB_PDF_DB
            const cachedOFPs = typeof getCachedOFPs === 'function' ? await getCachedOFPs(true) : [];
            if (!cachedOFPs || cachedOFPs.length === 0) return;

            const activeId = localStorage.getItem('activeOFPId');
            const cutoffDate = new Date();
            cutoffDate.setDate(cutoffDate.getDate() - retentionDays);

            for (const ofp of cachedOFPs) {
                // Never purge the currently active flight
                if (activeId && String(ofp.id) === String(activeId)) continue;

                // Determine the flight date or record creation date
                const dateVal = ofp.date || ofp.flightDate || ofp.uploadTime;
                if (!dateVal) continue;

                const ofpDate = new Date(dateVal);
                
                // If the flight date is older than retention threshold (7 days ago)
                if (!isNaN(ofpDate.getTime()) && ofpDate < cutoffDate) {
                    
                    // Delete record & PDF blob from EFB_PDF_DB
                    if (typeof deleteOFPFromDB === 'function') {
                        await deleteOFPFromDB(ofp.id);
                    }

                    // Clean up associated localStorage flags
                    const extId = ofp.externalFlightId || ofp.flightId;
                    if (extId) {
                        localStorage.removeItem(`skyplan_finalized_${extId}`);
                    }
                }
            }
        } catch (e) {
            console.warn("Failed to clean up old OFPs:", e);
        }
    }

    async function extractPdfFromZipOrRaw(inputData) {
        if (!inputData) return null;
        let bytes = null;

        if (typeof inputData === 'string') {
            const cleanB64 = inputData.replace(/^data:application\/[a-z-]+;base64,/, '').trim();
            if (cleanB64.length < 50) return null;
            try {
                const binaryString = atob(cleanB64);
                bytes = new Uint8Array(binaryString.length);
                for (let i = 0; i < binaryString.length; i++) {
                    bytes[i] = binaryString.charCodeAt(i);
                }
            } catch (e) {
                return null;
            }
        } else if (inputData instanceof ArrayBuffer) {
            bytes = new Uint8Array(inputData);
        } else if (inputData instanceof Uint8Array) {
            bytes = inputData;
        }

        if (!bytes || bytes.length < 50) return null;

        // A. Check for ZIP Magic Bytes: PK\x03\x04 (0x50, 0x4B, 0x03, 0x04)
        const isZip = (bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04);

        if (isZip && typeof JSZip !== 'undefined') {
            try {
                const zip = await JSZip.loadAsync(bytes);
                const pdfEntry = Object.values(zip.files).find(f => !f.dir && f.name.toLowerCase().endsWith('.pdf'));
                if (pdfEntry) {
                    return await pdfEntry.async('uint8array');
                }
            } catch (err) {
                console.warn("[ZIP Unpacker Warning]", err);
            }
        }

        // B. Check for PDF Magic Bytes: %PDF- (0x25, 0x50, 0x44, 0x46)
        let pdfStart = -1;
        for (let i = 0; i < Math.min(bytes.length - 4, 2048); i++) {
            if (bytes[i] === 0x25 && bytes[i+1] === 0x50 && bytes[i+2] === 0x44 && bytes[i+3] === 0x46) {
                pdfStart = i;
                break;
            }
        }

        if (pdfStart !== -1) {
            return bytes.subarray(pdfStart);
        }

        return null;
    }

    async function getLocalFinalizedPdfBlob(flightId, flightNum, dateStr) {
        try {
            const cachedOFPs = typeof getCachedOFPs === 'function' ? await getCachedOFPs(true) : [];
            const fDigits = String(flightNum || '').replace(/[^0-9]/g, '').replace(/^0+/, '');
            const fDateStr = String(dateStr || '').replace(/[-/]/g, '');

            const localMatch = cachedOFPs.find(o => {
                if (!o || !o.loggedPdfData) return false;
                
                const oExtId = String(o.externalFlightId || o.flightId || o.skyplanFlightId || o.extId || o.id || '');
                if (flightId && oExtId && String(flightId) === oExtId) return true;

                const oDigits = String(o.flightNumber || o.flight || '').replace(/[^0-9]/g, '').replace(/^0+/, '');
                const oDateStr = String(o.flightDate || o.date || '').replace(/[-/]/g, '');

                return (fDigits && oDigits && fDigits === oDigits && fDateStr && oDateStr && fDateStr === oDateStr);
            });

            if (localMatch && localMatch.loggedPdfData) {
                if (localMatch.loggedPdfData instanceof Blob) {
                    return localMatch.loggedPdfData;
                }
                const buf = localMatch.loggedPdfData instanceof ArrayBuffer 
                    ? localMatch.loggedPdfData 
                    : new Uint8Array(localMatch.loggedPdfData);
                return new Blob([buf], { type: 'application/pdf' });
            }
        } catch (e) {
            console.warn("[Local PDF Lookup] Warning:", e);
        }
        return null;
    }

    async function preloadAssignedOFPs(flights, token) {
        if (!navigator.onLine || !Array.isArray(flights) || flights.length === 0) return;

        // Auto-resolve token if omitted or expired
        const authToken = token || (typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken().catch(() => null) : null);
        if (!authToken) return;

        // 1. Run automatic cleanup if utility is available (non-fatal)
        if (typeof cleanupOldOfflineOFPs === 'function') {
            try {
                await cleanupOldOfflineOFPs(7);
            } catch (cleanupErr) {
                console.warn("[Cache Cleanup Warning]", cleanupErr);
            }
        }

        const now = new Date();

        // 2. Pre-cache eligible assigned flights (-12h past to +36h future)
        for (const f of flights) {
            if (!f || typeof f !== 'object') continue;

            const flightId = f.ID || f.id || f.FlightID || f.FlightId;
            if (!flightId) continue;

            const carrier = (f.CarrierCode || f.carrierCode || '').trim();
            const rawFltNum = String(f.FlightNumber || f.flightNumber || '').trim();
            const flightNum = rawFltNum.startsWith(carrier) ? rawFltNum : `${carrier}${rawFltNum}`;

            const rawStd = f.StdLt || f.Std || f.std || f.Date || '';
            const dateStr = rawStd ? String(rawStd).split('T')[0].split(' ')[0] : '';

            // Safe ISO conversion for cross-browser date parsing
            let hoursUntilStd = 0;
            if (rawStd) {
                const formattedIso = String(rawStd).replace(' ', 'T');
                const stdDate = new Date(formattedIso);
                if (!isNaN(stdDate.getTime())) {
                    hoursUntilStd = (stdDate.getTime() - now.getTime()) / (1000 * 60 * 60);
                }
            }

            // Only pre-cache flights departing between 12 hours ago and 36 hours ahead
            if (hoursUntilStd > 36 || hoursUntilStd < -12) {
                continue;
            }

            try {
                let hasValidCache = false;
                if (typeof getPdfFromOfflineCache === 'function') {
                    const existing = await getPdfFromOfflineCache(flightId, flightNum, dateStr);
                    if (existing && existing.pdfBytes && (existing.pdfBytes.byteLength || existing.pdfBytes.length || 0) > 500) {
                        hasValidCache = true;
                    }
                }

                if (!hasValidCache && typeof fetchSkyplanOFPBytes === 'function') {
                    await fetchSkyplanOFPBytes(flightId, authToken, flightNum, dateStr);
                }
            } catch (e) {
                console.info(`[Preload Skipped] ${flightNum}: ${e.message}`);
            }
        }
    }

    async function fetchSkyplanOFPBytes(flightId, token, flightNum = '', dateStr = '') {
        if (!flightId) {
            throw new Error("Cannot fetch OFP: Missing flightId.");
        }

        const safeGetOffline = async () => {
            if (typeof getPdfFromOfflineCache === 'function') {
                try {
                    const cached = await getPdfFromOfflineCache(flightId, flightNum, dateStr);
                    if (cached && cached.pdfBytes && (cached.pdfBytes.byteLength || cached.pdfBytes.length) > 0) {
                        return cached;
                    }
                } catch (e) {
                    console.warn("[Offline Cache Read Error]", e);
                }
            }
            return null;
        };

        // 0. Offline Early Exit
        if (!navigator.onLine) {
            const offlineData = await safeGetOffline();
            if (offlineData) return offlineData;
            throw new Error(`Device offline. ${flightNum || 'Flight'} has not been cached for offline use yet.`);
        }

        // Auto-resolve token if omitted
        const authToken = token || (typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken().catch(() => null) : null);
        if (!authToken) {
            const offlineData = await safeGetOffline();
            if (offlineData) return offlineData;
            throw new Error("Skyplan authentication token missing or expired.");
        }

        // 1. Query v2 for finalization metadata
        let isFinalizedOnServer = false;
        let v2Status = null;

        try {
            const v2Resp = await fetch(`https://kcskyplanapi.airastana.com/api/v2/flights/${flightId}/ofp`, {
                headers: { 'Authorization': `Bearer ${authToken}` }
            });
            
            v2Status = v2Resp.status;

            if (v2Resp.ok) {
                const v2Data = await v2Resp.json();
                const filledObj = v2Data['Filled Document'] || v2Data.FilledDocument || v2Data.filledDocument;
                const hasFilledFlag = v2Data.HasFilledDocument || v2Data.hasFilledDocument || v2Data.isFinalized || v2Data.IsFinalized;
                
                if ((filledObj && typeof filledObj === 'object') || hasFilledFlag === true || hasFilledFlag === 'true') {
                    isFinalizedOnServer = true;
                    try {
                        localStorage.setItem(`skyplan_finalized_${flightId}`, 'true');
                    } catch (e) {}
                }
            }
        } catch (e) {
            console.warn('[Skyplan v2 Metadata Warning]', e);
        }

        // Immediate bail-out if flight plan is not generated by dispatch
        if (v2Status === 422) {
            throw new Error(`OFP not generated by flight dispatch yet (HTTP 422).`);
        }

        // 2. Query v1 endpoint for PDF payload
        const v1Url = `https://kcskyplanapi.airastana.com/api/v1/flights/${flightId}/ofp`;
        let v1Resp = null;
        try {
            v1Resp = await fetch(v1Url, { headers: { 'Authorization': `Bearer ${authToken}` } });
        } catch (netErr) {
            console.warn("[Skyplan v1 Network Error]", netErr);
            const offlineData = await safeGetOffline();
            if (offlineData) return offlineData;
            throw new Error("Network request failed while downloading OFP.");
        }

        if (v1Resp.status === 401 || v1Resp.status === 403) {
            const offlineData = await safeGetOffline();
            if (offlineData) return offlineData;
            throw new Error("Skyplan authentication rejected (HTTP " + v1Resp.status + "). Please re-login.");
        }

        if (v1Resp.status === 422) {
            throw new Error(`OFP not generated by flight dispatch yet (HTTP 422).`);
        }

        if (!v1Resp.ok) {
            const offlineData = await safeGetOffline();
            if (offlineData) return offlineData;
            throw new Error(`Skyplan server error (HTTP ${v1Resp.status})`);
        }

        let rawPayload = null;
        const contentType = v1Resp.headers.get('content-type') || '';

        if (contentType.includes('application/json')) {
            const v1Data = await v1Resp.json();
            rawPayload = v1Data.FileContent || v1Data.File || v1Data.fileContent || v1Data.file;
        } else {
            // Direct binary response fallback
            rawPayload = await v1Resp.arrayBuffer();
        }

        if (!rawPayload) {
            throw new Error("No OFP document content returned by Skyplan.");
        }

        // 3. Decompress ZIP or parse raw PDF
        if (typeof extractPdfFromZipOrRaw !== 'function') {
            throw new Error("PDF decompression utility (extractPdfFromZipOrRaw) is missing.");
        }

        const pdfBytes = await extractPdfFromZipOrRaw(rawPayload);
        const byteLength = pdfBytes ? (pdfBytes.byteLength || pdfBytes.length || 0) : 0;

        if (!pdfBytes || byteLength < 500) {
            throw new Error("Failed to extract valid PDF from Skyplan response (document corrupted or empty).");
        }

        // 4. Save to offline cache (non-blocking, non-fatal)
        if (typeof savePdfToOfflineCache === 'function') {
            try {
                await savePdfToOfflineCache(flightId, flightNum, dateStr, pdfBytes, isFinalizedOnServer);
            } catch (cacheErr) {
                console.warn("[Offline Cache Write Warning]", cacheErr);
            }
        }

        return { 
            pdfBytes, 
            isFinalized: isFinalizedOnServer, 
            isServerFilled: isFinalizedOnServer,
            isCached: false 
        };
    }

    function promptForTokenModal() {
        if (window._tokenModalPromise) return window._tokenModalPromise;

        window._tokenModalPromise = new Promise(async (resolve) => {
            let isResolved = false;

            const finish = (resultToken) => {
                if (isResolved) return;
                isResolved = true;
                window._tokenModalPromise = null;
                resolve(resultToken);
            };

            const cleanToken = (input) => {
                if (!input || typeof input !== 'string') return null;
                let t = input.trim().replace(/^Bearer\s+/i, '').replace(/^"+|"+$/g, '').trim();
                return (t === 'null' || t === 'undefined' || t === '') ? null : t;
            };

            const bodyHTML = `
                <div style="display: flex; flex-direction: column; gap: 10px;">
                    <label style="font-size: 12px; font-weight: 600; color: var(--dim);">Paste New Skyplan Access Token</label>
                    <textarea id="modal-skyplan-token" placeholder='eyJhbGciOi...' 
                        style="width: 100%; height: 120px; padding: 10px; border-radius: 8px; background: var(--input); color: var(--text); border: 1px solid var(--border); font-size: 13px; font-family: monospace; resize: vertical; word-break: break-all; outline: none; box-sizing: border-box;"></textarea>
                </div>
            `;

            if (typeof createModal === 'function') {
                try {
                    const modalResult = await createModal({
                        title: 'Skyplan Token Expired',
                        icon: '🔑',
                        type: 'info',
                        confirmText: 'Save Token',
                        cancelText: 'Disregard',
                        centered: true,
                        compact: true,
                        maxWidth: '500px',
                        bodyHTML: bodyHTML,
                        onConfirm: () => {
                            const inputElem = document.getElementById('modal-skyplan-token');
                            const rawToken = cleanToken(inputElem ? inputElem.value : '');

                            if (rawToken) {
                                try {
                                    localStorage.setItem('skyplan_token', rawToken);
                                } catch (e) {
                                    console.warn("Could not persist skyplan token:", e);
                                }

                                const settingInput = document.getElementById('skyplan_token');
                                if (settingInput) settingInput.value = rawToken;

                                if (typeof showToast === 'function') showToast('Skyplan token updated!', 'success');
                                finish(rawToken);
                            } else {
                                if (typeof showToast === 'function') showToast('No valid token provided', 'warning');
                                finish(null);
                            }
                        },
                        onCancel: () => finish(null)
                    });

                    // Handle promise-resolving modal architectures
                    if (modalResult === false) {
                        finish(null);
                    }
                } catch (err) {
                    console.error("Modal execution failed:", err);
                    finish(null);
                }
            } else {
                // Native fallback prompt
                let rawToken = prompt("Skyplan Access Token expired. Please paste new token:");
                const cleaned = cleanToken(rawToken);
                if (cleaned) {
                    try {
                        localStorage.setItem('skyplan_token', cleaned);
                    } catch (e) {}
                    finish(cleaned);
                } else {
                    finish(null);
                }
            }

            // Safety fallback: auto-resolve after 5 minutes if modal is abandoned in DOM
            setTimeout(() => finish(null), 300000);
        });

        return window._tokenModalPromise;
    }

    window.getValidSkyplanToken = async function() {
        // 1. Concurrent Request De-duplication Lock
        if (window._skyplanTokenPromise) {
            return await window._skyplanTokenPromise;
        }

        const safePromptModal = async () => {
            if (typeof promptForTokenModal === 'function') {
                try {
                    window._skyplanTokenPromise = promptForTokenModal();
                    const newToken = await window._skyplanTokenPromise;
                    return newToken ? String(newToken).trim().replace(/^Bearer\s+/i, '').replace(/^"+|"+$/g, '').trim() : null;
                } finally {
                    window._skyplanTokenPromise = null;
                }
            }
            console.warn("promptForTokenModal function is missing.");
            return null;
        };

        // Helper: Safely parse JWT payload even if decodeJWT utility is missing
        const parseJwt = (t) => {
            if (typeof decodeJWT === 'function') {
                try {
                    const res = decodeJWT(t);
                    if (res) return res;
                } catch (e) { /* fallback to manual decode */ }
            }
            try {
                const parts = t.split('.');
                if (parts.length !== 3) return null;
                const base64Url = parts[1];
                const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
                const jsonPayload = decodeURIComponent(
                    atob(base64)
                        .split('')
                        .map(c => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
                        .join('')
                );
                return JSON.parse(jsonPayload);
            } catch (e) {
                return null;
            }
        };

        // 2. Retrieve & Clean Local Storage Token
        let token = null;
        try {
            token = localStorage.getItem('skyplan_token');
        } catch (e) {
            console.warn("localStorage access restricted:", e);
        }

        if (token) {
            token = token.trim().replace(/^Bearer\s+/i, '').replace(/^"+|"+$/g, '').trim();
            if (token === 'null' || token === 'undefined' || token === '') {
                token = null;
            } else {
                try {
                    localStorage.setItem('skyplan_token', token);
                } catch (e) {}
            }
        }

        // 3. Missing Token -> Request via modal
        if (!token) {
            return await safePromptModal();
        }

        // 4. Validate Structure
        const decoded = parseJwt(token);
        if (!decoded || typeof decoded.exp !== 'number') {
            console.warn("Malformed JWT token found in storage.");
            return await safePromptModal();
        }

        // 5. Check Expiration (with 5-minute safety buffer)
        const now = Math.floor(Date.now() / 1000);
        if (decoded.exp <= now + 300) {
            console.warn("Skyplan token expired or expiring within 5 minutes.");
            return await safePromptModal();
        }

        // 6. Token is valid
        return token;
    };

    window.loadAssignedFlights = async function(isManualSearch = false, forceOnlineSync = false) {
        const container = document.getElementById('assigned-flights-container');
        const badgeEl = document.getElementById('assigned-cache-badge');
        if (!container) return;

        const cacheKey = 'assigned_flights_cache';
        const cacheTimeKey = 'assigned_flights_cache_time';

        const formatDateLocal = (date) => {
            const y = date.getFullYear();
            const m = String(date.getMonth() + 1).padStart(2, '0');
            const d = String(date.getDate()).padStart(2, '0');
            return `${y}-${m}-${d}`;
        };

        const escapeQuotes = (str) => String(str || '').replace(/'/g, "\\'").replace(/"/g, '&quot;');

        const getCachedFlights = () => {
            try {
                const raw = localStorage.getItem(cacheKey);
                const rawTime = localStorage.getItem(cacheTimeKey) || '';
                const flights = raw ? JSON.parse(raw) : null;
                return { flights: Array.isArray(flights) ? flights : null, lastSyncTime: rawTime };
            } catch (e) {
                return { flights: null, lastSyncTime: '' };
            }
        };

        const renderTable = async (flights, isCached = false, lastSyncTime = '') => {
            if (badgeEl) {
                if (isCached) {
                    badgeEl.style.display = 'inline-block';
                    badgeEl.textContent = `OFFLINE SINCE: ${lastSyncTime ? '(' + lastSyncTime + ')' : ''}`;
                } else {
                    badgeEl.style.display = 'none';
                }
            }

            if (!flights || flights.length === 0) {
                container.innerHTML = '<div style="color: var(--dim); text-align: center; padding: 40px; font-family: sans-serif;">No assigned flights found for the selected period.</div>';
                return;
            }

            const cachedOFPs = typeof getCachedOFPs === 'function' ? await getCachedOFPs(true) : [];
            const todayStr = formatDateLocal(new Date());

            let html = `
                <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 14px;">
                    <thead style="background: var(--panel); position: sticky; top: 0; z-index: 10;">
                        <tr>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">Date</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">Flight</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">Routing</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">STD</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">STA</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">Block</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent);">Aircraft</th>
                            <th style="padding: 12px 15px; border-bottom: 1px solid var(--border); color: var(--accent); text-align: right;">Action</th>
                        </tr>
                    </thead>
                    <tbody>
            `;

            flights.forEach(f => {
                if (!f || typeof f !== 'object') return;

                const dateStr = f.StdLt ? String(f.StdLt).split('T')[0] : (f.Date ? String(f.Date).split('T')[0] : 'Unknown');
                const carrier = String(f.CarrierCode || f.carrierCode || '').trim();
                const fltNo = String(f.FlightNumber || f.flightNumber || '').trim();
                const flightNum = (carrier && fltNo.startsWith(carrier)) ? fltNo : `${carrier}${fltNo}`;
                
                const depStn = String(f.DepartureStationIcaoCode || f.DepartureStationCode || 'XXXX').trim();
                const arrStn = String(f.ArrivalStationIcaoCode || f.ArrivalStationCode || 'XXXX').trim();
                const routing = `${depStn} ➔ ${arrStn}`;
                
                const stdStr = f.StdLt && String(f.StdLt).includes('T') ? String(f.StdLt).split('T')[1].substring(0, 5) : (String(f.Std || '--:--'));
                const staStr = f.StaLt && String(f.StaLt).includes('T') ? String(f.StaLt).split('T')[1].substring(0, 5) : (String(f.Sta || '--:--'));
                
                const aircraft = String(f.RegistrationNumber || f.AircraftDescription || 'TBA').trim();

                // Calculate Block Time
                let blockTime = '--:--';
                const durationMins = Number(f.DurationMinutes);
                if (!isNaN(durationMins) && durationMins > 0) {
                    const hrs = Math.floor(durationMins / 60);
                    const mins = durationMins % 60;
                    blockTime = `${hrs}h ${String(mins).padStart(2, '0')}m`;
                } else if (f.Std && f.Sta) {
                    const diffMs = new Date(f.Sta) - new Date(f.Std);
                    if (diffMs > 0) {
                        const hrs = Math.floor(diffMs / 3600000);
                        const mins = Math.floor((diffMs % 3600000) / 60000);
                        blockTime = `${hrs}h ${String(mins).padStart(2, '0')}m`;
                    }
                }

                // Detect finalization state
                const isFinalized = typeof isFlightFinalized === 'function' ? isFlightFinalized(f, cachedOFPs) : false;
                const isToday = (dateStr === todayStr);
                const todayRowHighlight = isToday ? 'border-left: 4px solid var(--success); background: rgba(50, 215, 75, 0.08);' : '';

                const btnBaseStyle = `height: 30px; padding: 0 12px; font-size: 12px; font-weight: 600; display: inline-flex; align-items: center; justify-content: center; gap: 4px; border-radius: 6px; box-sizing: border-box; white-space: nowrap; transition: all 0.2s; cursor: pointer;`;

                const flightId = f.ID || f.id || f.FlightID || f.FlightId || '';
                const safeId = escapeQuotes(flightId);
                const safeFlight = escapeQuotes(flightNum);
                const safeDate = escapeQuotes(dateStr);
                const safeReg = escapeQuotes(f.RegistrationNumber || '');

                const actionHtml = isFinalized 
                    ? `
                        <div style="display: flex; gap: 6px; justify-content: flex-end; align-items: center;">
                            <span style="color: var(--success, #32d74b); font-size: 11px; font-weight: 700; display: inline-flex; align-items: center; gap: 3px;">
                                ✔ Finalized
                            </span>
                            <button onclick="previewOFPFromSkyplan('${safeId}', '${safeFlight}', '${safeDate}', '${safeReg}')" 
                                    style="${btnBaseStyle} background: var(--input); color: var(--text); border: 1px solid var(--border);">
                                View
                            </button>
                        </div>
                    `
                    : `
                        <div style="display: flex; gap: 6px; justify-content: flex-end; align-items: center;">
                            <button onclick="previewOFPFromSkyplan('${safeId}', '${safeFlight}', '${safeDate}', '${safeReg}')" 
                                    style="${btnBaseStyle} background: var(--input); color: var(--text); border: 1px solid var(--border);">
                                Preview / Activate
                            </button>
                        </div>
                    `;

                const aircraftClickable = (aircraft !== 'TBA' && aircraft !== '-')
                    ? `<span onclick="if(typeof navigateToADDTab === 'function') navigateToADDTab('${escapeQuotes(aircraft)}')" style="color: var(--accent); text-decoration: underline; cursor: pointer; font-weight: 600;">${aircraft}</span>`
                    : `<span style="color: var(--dim);">${aircraft}</span>`;

                html += `
                    <tr class="assigned-flight-row" style="${todayRowHighlight}">
                        <td style="padding: 14px 12px; ${isToday ? 'font-weight: bold; color: var(--success);' : 'color: var(--text);'}">${dateStr} ${isToday ? '★' : ''}</td>
                        <td class="assigned-flight" style="padding: 14px 12px; font-weight: 600;">${flightNum}</td>
                        <td style="padding: 14px 12px; color: var(--text); letter-spacing: 0.5px;">${routing}</td>
                        <td class="assigned-time" style="padding: 14px 12px; color: var(--text);">${stdStr}</td>
                        <td class="assigned-sta" style="padding: 14px 12px; color: var(--text);">${staStr}</td>
                        <td class="assigned-block" style="padding: 14px 12px;">${blockTime}</td>
                        <td class="assigned-reg" style="padding: 14px 12px;">${aircraftClickable}</td>
                        <td style="padding: 10px 12px; text-align: right;">${actionHtml}</td>
                    </tr>
                `;
            });

            html += `</tbody></table>`;
            container.innerHTML = html;

            if (typeof filterAssignedFlightsTable === 'function') filterAssignedFlightsTable();
        };

        // Offline mode early exit (unless forcing online sync)
        if (!navigator.onLine && !forceOnlineSync) {
            const { flights, lastSyncTime } = getCachedFlights();
            if (flights && flights.length > 0) {
                await renderTable(flights, true, lastSyncTime);
                return;
            } else {
                if (badgeEl) badgeEl.style.display = 'none';
                container.innerHTML = '<div style="color: var(--error); text-align: center; padding: 40px; font-family: sans-serif;">⚡ Offline: No cached flights available. Please connect online to sync roster.</div>';
                return;
            }
        }

        const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken().catch(() => null) : null;
        if (!token) {
            const { flights, lastSyncTime } = getCachedFlights();
            if (flights && flights.length > 0) {
                await renderTable(flights, true, lastSyncTime);
            } else {
                if (badgeEl) badgeEl.style.display = 'none';
                container.innerHTML = '<div style="color: var(--error); text-align: center; padding: 40px; font-family: sans-serif;">⚠️ No Skyplan token found. Please add it in Settings.</div>';
            }
            return;
        }

        const fromInput = document.getElementById('assigned-date-from');
        const toInput = document.getElementById('assigned-date-to');

        let fromStr = fromInput?.value;
        let toStr = toInput?.value;

        if (!fromStr || !toStr || !isManualSearch) {
            const today = new Date();
            const fromDate = new Date(today);
            fromDate.setDate(today.getDate() - 3);
            const toDate = new Date(today);
            toDate.setDate(today.getDate() + 3);

            fromStr = formatDateLocal(fromDate);
            toStr = formatDateLocal(toDate);

            if (fromInput) fromInput.value = fromStr;
            if (toInput) toInput.value = toStr;
        }

        container.innerHTML = `
            <div style="display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 60px 20px; gap: 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 14px; margin: 10px 0;">
                <div style="width: 32px; height: 32px; border: 3px solid rgba(255,255,255,0.15); border-top-color: var(--accent, #007aff); border-radius: 50%; animation: efbSpin 0.9s linear infinite;"></div>
                <div style="font-size: 14px; font-weight: 700; color: var(--text); letter-spacing: 0.3px;">Syncing roster with Skyplan...</div>
                <div style="font-size: 12px; color: var(--dim);">Fetching latest flight schedules and status</div>
                <style>
                    @keyframes efbSpin { 100% { transform: rotate(360deg); } }
                </style>
            </div>
        `;

        try {
            let employeeId = null;
            if (typeof decodeJWT === 'function') {
                try {
                    const employee = decodeJWT(token) || {};
                    employeeId = employee.employeeid || employee.EmployeeID || employee.employeeId || 
                                employee.nameid || employee.sub || 
                                employee['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'];
                } catch (e) {
                    console.warn('Failed to decode JWT for employee ID:', e);
                }
            }

            if (!employeeId) {
                const { flights, lastSyncTime } = getCachedFlights();
                if (flights && flights.length > 0) {
                    await renderTable(flights, true, lastSyncTime);
                } else {
                    if (badgeEl) badgeEl.style.display = 'none';
                    container.innerHTML = '<div style="color: var(--error); text-align: center; padding: 40px; font-family: sans-serif;">⚠️ Could not resolve Employee ID from token.</div>';
                }
                return;
            }

            const payload = {
                EmployeeID: String(employeeId),
                From: fromStr,
                To: toStr
            };

            const resp = await fetch('https://kcskyplanapi.airastana.com/api/v1/crew-roster-flights-details', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${token}`
                },
                body: JSON.stringify(payload)
            }).catch(() => null);

            if (!resp || !resp.ok) {
                const { flights, lastSyncTime } = getCachedFlights();
                if (flights && flights.length > 0) {
                    await renderTable(flights, true, lastSyncTime);
                    if (typeof showToast === 'function') showToast('OFFLINE: Displaying cached roster.', 'info');
                    return;
                }
                throw new Error(resp ? `API Error: ${resp.status}` : "Network connection error");
            }

            const data = await resp.json();
            let flights = Array.isArray(data.Flights) ? data.Flights : [];

            const allowedCarriers = ['KC', 'KZR', 'AYN', 'FS'];
            flights = flights.filter(f => f && allowedCarriers.includes(String(f.CarrierCode || '').trim().toUpperCase()));
            
            flights.sort((a, b) => {
                const tA = new Date(a.StdLt || a.Std || 0).getTime();
                const tB = new Date(b.StdLt || b.Std || 0).getTime();
                return tA - tB;
            });

            const syncTimeString = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            try {
                localStorage.setItem(cacheKey, JSON.stringify(flights));
                localStorage.setItem(cacheTimeKey, syncTimeString);
            } catch (e) {
                console.warn("Could not write roster cache:", e);
            }

            await renderTable(flights, false);

            // Background OFP caching
            if (typeof preloadAssignedOFPs === 'function') {
                setTimeout(() => {
                    try {
                        preloadAssignedOFPs(flights, token);
                    } catch (preErr) {
                        console.warn("Background preloading failed:", preErr);
                    }
                }, 500);
            }

        } catch (e) {
            console.error("Schedule fetch failed:", e);
            const { flights, lastSyncTime } = getCachedFlights();
            if (flights && flights.length > 0) {
                await renderTable(flights, true, lastSyncTime);
            } else {
                if (badgeEl) badgeEl.style.display = 'none';
                container.innerHTML = `<div style="color: var(--error); text-align: center; padding: 40px; font-family: sans-serif;">Error: ${e.message}</div>`;
            }
        }
    };

    function isFlightFinalized(f, cachedOFPs = []) {
        if (!f || typeof f !== 'object') return false;

        // Safe array guarantee
        const ofpList = Array.isArray(cachedOFPs) ? cachedOFPs : [];

        const flightIdStr = String(
            f.ID || f.id || f.FlightID || f.FlightId || f.flightId || f.externalFlightId || ''
        ).trim();

        // 1. Check local storage persistent flags
        if (flightIdStr && localStorage.getItem(`skyplan_finalized_${flightIdStr}`) === 'true') {
            return true;
        }

        // Helper to evaluate truthy/falsy booleans & boolean strings safely
        const isTruthyFlag = val => {
            if (typeof val === 'boolean') return val;
            if (typeof val === 'string') {
                const s = val.trim().toLowerCase();
                return s === 'true' || s === '1';
            }
            if (typeof val === 'number') return val === 1;
            return Boolean(val);
        };

        // 2. Direct inspection of server payload flags
        const serverFinalized = 
            f['Filled Document'] || f.FilledDocument || f.filledDocument ||
            f.isFinalized || f.IsFinalized || f.is_finalized ||
            f.HasFilledDocument || f.hasFilledDocument;

        if (serverFinalized && isTruthyFlag(serverFinalized)) {
            return true;
        }

        // Helper to normalize dates to standard YYYY-MM-DD
        const normalizeDateStr = raw => {
            if (!raw) return '';
            const s = String(raw).split('T')[0].trim();
            const parts = s.split(/[-/.]/);
            if (parts.length === 3) {
                if (parts[0].length === 4) {
                    // YYYY-MM-DD
                    return `${parts[0]}-${parts[1].padStart(2, '0')}-${parts[2].padStart(2, '0')}`;
                } else if (parts[2].length === 4) {
                    // DD-MM-YYYY
                    return `${parts[2]}-${parts[1].padStart(2, '0')}-${parts[0].padStart(2, '0')}`;
                }
            }
            const d = new Date(s);
            if (!isNaN(d.getTime())) {
                const y = d.getFullYear();
                const m = String(d.getMonth() + 1).padStart(2, '0');
                const day = String(d.getDate()).padStart(2, '0');
                return `${y}-${m}-${day}`;
            }
            return s.replace(/[^0-9]/g, '');
        };

        // Helper to extract clean numeric digits for flight number comparison
        const extractDigits = num => {
            const d = String(num || '').replace(/\D/g, '');
            return d ? String(parseInt(d, 10)) : '';
        };

        const fDigits = extractDigits(f.FlightNumber || f.flightNumber || f.flt || f.flight || '');
        const fDateStr = normalizeDateStr(f.StdLt || f.Std || f.std || f.Date || f.date || f.flightDate || f.StdUtc || '');

        // 3. Inspect cached local OFP records
        const localMatch = ofpList.find(o => {
            if (!o || typeof o !== 'object') return false;

            const isRecordFinalized = 
                isTruthyFlag(o.finalized) || 
                isTruthyFlag(o.isFinalized) || 
                Boolean(o.finalizedAt);

            if (!isRecordFinalized) return false;

            // Exact ID matching
            const oExtId = String(o.externalFlightId || o.flightId || o.skyplanFlightId || o.extId || o.id || '').trim();
            if (flightIdStr && oExtId && flightIdStr === oExtId) {
                return true;
            }

            // Fuzzy match on Flight Number and Normalized Date
            const oDigits = extractDigits(o.flightNumber || o.flight || o['j-flt'] || '');
            const oDateStr = normalizeDateStr(o.flightDate || o.date || o['j-date'] || '');

            return Boolean(fDigits && oDigits && fDigits === oDigits && fDateStr && oDateStr && fDateStr === oDateStr);
        });

        return Boolean(localMatch);
    }

    async function fetchCrewInfo(flightId, token = null) {
        if (!flightId) {
            console.warn('[Crew Fetch] Aborted: Missing flightId.');
            return null;
        }

        try {
            // Auto-resolve token if not passed directly
            const authToken = token || (typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken().catch(() => null) : null);
            if (!authToken) {
                throw new Error("Authentication token is missing or expired.");
            }

            const resp = await fetch('https://kcskyplanapi.airastana.com/api/v1/flights-crew-members', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${authToken}`
                },
                body: JSON.stringify({ FlightIDs: [flightId] })
            });

            if (!resp.ok) {
                throw new Error(`Server returned HTTP ${resp.status}`);
            }

            const data = await resp.json();
            const flightList = Array.isArray(data.FlightsCrewMembers) ? data.FlightsCrewMembers : [];
            
            // Find matching flight entry or fallback to first element
            const flightData = flightList.find(f => String(f.FlightID || f.flightId || f.FlightId) === String(flightId)) || flightList[0];

            if (!flightData || !Array.isArray(flightData.CrewMembers) || flightData.CrewMembers.length === 0) {
                window.crewData = [];
                if (typeof updateCrewDatalists === 'function') updateCrewDatalists();
                return { crewData: [] };
            }

            const extractEmpId = m => String(
                m.EmployeeID || m.EmployeeId || m.employeeId || 
                m.StaffNo || m.StaffNumber || m.staffNo || 
                m.Code || m.code || m.Id || m.id || ''
            ).trim();

            const flightDeckPositions = ['CP', 'CAPT', 'PIC', 'P1', 'FO', 'SIC', 'P2', 'SO'];
            
            const rawMembers = flightData.CrewMembers;
            const flightDeck = [];
            const cabinCrew = [];

            rawMembers.forEach(m => {
                if (!m || typeof m !== 'object') return;
                const pos = String(m.Position || m.position || m.Rank || '').trim().toUpperCase();
                if (flightDeckPositions.includes(pos)) {
                    flightDeck.push(m);
                } else {
                    cabinCrew.push(m);
                }
            });

            const formattedCrew = [...flightDeck, ...cabinCrew].map(m => ({
                EmployeeID: extractEmpId(m),
                FirstName: String(m.FirstName || m.firstName || '').trim(),
                LastName: String(m.LastName || m.lastName || '').trim(),
                Position: String(m.Position || m.position || '').trim().toUpperCase()
            })).filter(m => m.FirstName || m.LastName || m.EmployeeID);

            // Cache in memory
            window.crewData = formattedCrew;

            // Permanent save to active flight storage
            try {
                const rawActiveId = localStorage.getItem('activeOFPId');
                if (rawActiveId && typeof saveOFPUserData === 'function') {
                    const numericId = Number(rawActiveId);
                    const activeId = (!isNaN(numericId) && String(rawActiveId).trim() !== '') ? numericId : rawActiveId;
                    await saveOFPUserData(activeId, { crewData: formattedCrew });
                }
            } catch (storageErr) {
                console.warn('[Crew Storage Warning]', storageErr);
            }

            // Trigger UI dropdown refresh
            if (typeof updateCrewDatalists === 'function') {
                updateCrewDatalists();
            }

            return { crewData: formattedCrew };
        } catch (e) {
            console.error('[Crew Fetch] Error:', e);
            return null;
        }
    }

    async function uploadOFPToSkyplan(pdfBytes, filename) {
        if (!pdfBytes || (pdfBytes.byteLength === 0 && pdfBytes.size === 0)) {
            throw new Error("Cannot upload OFP: PDF document data is empty.");
        }

        let extId = window.currentExternalFlightId || localStorage.getItem('activeExternalFlightId');
        
        // 1. Gather flight details from DOM or state (including j-dest fallback)
        const fltRaw = (document.getElementById('j-flt')?.value || document.getElementById('view-flt')?.innerText || '').trim();
        const dateRaw = (document.getElementById('j-date')?.value || document.getElementById('view-date')?.innerText || '').trim();
        const depRaw = (document.getElementById('j-dep')?.value || document.getElementById('view-dep')?.innerText || '').trim();
        const arrRaw = (document.getElementById('j-dest')?.value || document.getElementById('j-arr')?.value || document.getElementById('view-arr')?.innerText || '').trim();

        // Safe external flight ID lookup
        if (!extId && fltRaw && dateRaw && depRaw && typeof fetchFlightIdFromRoster === 'function') {
            try {
                extId = await fetchFlightIdFromRoster(dateRaw, fltRaw, depRaw);
                if (extId) window.currentExternalFlightId = extId;
            } catch (rosterErr) {
                console.warn("Roster lookup for flight ID failed:", rosterErr);
            }
        }

        if (!extId) {
            throw new Error("Skyplan Flight ID missing. Please ensure the flight was synced from the Skyplan roster.");
        }

        const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken() : null;
        if (!token) {
            throw new Error("Skyplan authentication token missing or expired. Please log in again.");
        }

        // 2. Format Carrier & 4-Digit Zero-Padded Flight Number (e.g., KC979 -> KZR0979, FS7123 -> AYN7123)
        const fltUpper = fltRaw.toUpperCase();
        let carrier = 'KZR';
        if (fltUpper.startsWith('FS') || fltUpper.startsWith('AYN')) {
            carrier = 'AYN';
        } else if (fltUpper.startsWith('KC') || fltUpper.startsWith('KZR')) {
            carrier = 'KZR';
        }

        const digitsOnly = fltRaw.replace(/\D/g, '');
        const paddedFltNum = digitsOnly ? digitsOnly.padStart(4, '0') : '0000';
        const formattedFlightCode = `${carrier}${paddedFltNum}`;

        // 3. Robust Date Formatting (YYYY-MM-DD) without timezone shifts
        let formattedDate = 'UnknownDate';
        if (dateRaw) {
            const parts = dateRaw.split(/[-/.]/);
            if (parts.length === 3) {
                if (parts[0].length === 4) {
                    // Format: YYYY-MM-DD
                    formattedDate = `${parts[0]}-${parts[1].padStart(2, '0')}-${parts[2].padStart(2, '0')}`;
                } else if (parts[2].length === 4) {
                    // Format: DD-MM-YYYY
                    formattedDate = `${parts[2]}-${parts[1].padStart(2, '0')}-${parts[0].padStart(2, '0')}`;
                }
            } else {
                const d = new Date(dateRaw);
                if (!isNaN(d.getTime())) {
                    const year = d.getFullYear();
                    const month = String(d.getMonth() + 1).padStart(2, '0');
                    const day = String(d.getDate()).padStart(2, '0');
                    formattedDate = `${year}-${month}-${day}`;
                }
            }
        }

        // 4. Format Routing (e.g., UACC-UARR)
        const depIcao = depRaw.replace(/[^A-Za-z]/g, '').toUpperCase() || 'XXXX';
        const arrIcao = arrRaw.replace(/[^A-Za-z]/g, '').toUpperCase() || 'XXXX';
        const routingStr = `${depIcao}-${arrIcao}`;

        // 5. Extract & Pad OFP Request Number (01, 02, etc.)
        const rawReq = window.ofpRequestNumber || document.getElementById('j-ofp-req')?.value || '1';
        const ofpReq = String(rawReq).replace(/\D/g, '').padStart(2, '0') || '01';

        // 6. Build Skyplan Structured Filename
        // Structure: KZR0979_2026-08-04_UACC-UARR-01_450213_FILLED_1785845587087.pdf
        const skyplanCompliantFilename = `${formattedFlightCode}_${formattedDate}_${routingStr}-${ofpReq}_${extId}_FILLED_${Date.now()}.pdf`;

        console.log("[Skyplan Upload] Sending structured file:", skyplanCompliantFilename);

        // 7. Prepare and Send Multipart Request
        const blob = (pdfBytes instanceof Blob) ? pdfBytes : new Blob([pdfBytes], { type: 'application/pdf' });
        const formData = new FormData();
        formData.append('file', blob, skyplanCompliantFilename);

        const uploadUrl = `https://kcskyplanapi.airastana.com/api/v1/flights/${extId}/ofp/upload`;

        const response = await fetch(uploadUrl, {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${token}` },
            body: formData
        });

        if (response.status === 204 || response.ok) {
            localStorage.setItem(`skyplan_finalized_${extId}`, 'true');
            return true;
        } else {
            const errText = await response.text().catch(() => '');
            throw new Error(`Upload failed (HTTP ${response.status}): ${errText || 'Server Error'}`);
        }
    }

    window.importOFPFromSkyplan = async function(flightId, flightNum, dateStr, tailNumber, preloadedPdfBytes = null) {
        showModalLoader("Activating OFP", `Analyzing and preparing flight plan for <strong>${flightNum || 'Flight'}</strong>...`);

        try {
            let pdfBytes = preloadedPdfBytes;
            let isFinalized = false;

            // 1. Fetch bytes if not passed from preview
            if (!pdfBytes || (pdfBytes.byteLength || pdfBytes.length || 0) < 500) {
                if (!navigator.onLine && typeof getPdfFromOfflineCache === 'function') {
                    const cached = await getPdfFromOfflineCache(flightId, flightNum, dateStr);
                    if (cached && cached.pdfBytes) {
                        pdfBytes = cached.pdfBytes;
                        isFinalized = Boolean(cached.isFinalized);
                    }
                }

                if (!pdfBytes) {
                    const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken().catch(() => null) : null;
                    if (typeof fetchSkyplanOFPBytes !== 'function') throw new Error("fetchSkyplanOFPBytes service is unavailable.");
                    
                    const result = await fetchSkyplanOFPBytes(flightId, token, flightNum, dateStr);
                    if (result && result.pdfBytes) {
                        pdfBytes = result.pdfBytes;
                        isFinalized = Boolean(result.isFinalized);
                    }
                }
            }

            if (!pdfBytes || (pdfBytes.byteLength || pdfBytes.length || 0) < 500) {
                throw new Error("Document data is missing or corrupted.");
            }

            const safeDate = dateStr ? String(dateStr).replace(/[-/.]/g, '') : 'UnknownDate';
            const safeFlight = flightNum ? String(flightNum).replace(/\s+/g, '') : 'UnknownFlight';

            // 2. Handle already finalized flight
            if (isFinalized) {
                hideModalLoader();
                try {
                    localStorage.setItem(`skyplan_finalized_${flightId}`, 'true');
                } catch (e) {}

                const blob = new Blob([pdfBytes], { type: 'application/pdf' });
                const fileName = `${safeFlight}_${safeDate}_FINALIZED.pdf`;
                if (typeof downloadBlob === 'function') downloadBlob(blob, fileName);

                if (typeof createModal === 'function') {
                    createModal({
                        title: 'Already Finalized',
                        message: `The OFP for <strong>${flightNum}</strong> has already been finalized on Cloud and cannot be edited.`,
                        type: 'info',
                        icon: 'ℹ️',
                        confirmText: 'OK',
                        compact: true
                    });
                }
                return;
            }

            // 3. Convert bytes to File and run analysis
            const fileName = `${safeFlight}_${safeDate}_OFP.pdf`;
            const file = new File([pdfBytes], fileName, { type: 'application/pdf' });

            if (typeof runAnalysis !== 'function') {
                throw new Error("Core PDF analyzer (runAnalysis) is missing.");
            }

            const analysisResult = await runAnalysis(file, false);
            
            let newId = (analysisResult && typeof analysisResult === 'object') 
                ? (analysisResult.id ?? analysisResult.recordId) 
                : localStorage.getItem('activeOFPId');

            // 4. Activate OFP in UI
            if (newId !== null && newId !== undefined) {
                const numVal = Number(newId);
                newId = (!isNaN(numVal) && String(newId).trim() !== '') ? numVal : newId;

                if (typeof window.activateOFP === 'function') {
                    await window.activateOFP(newId, true);
                }
            }

            // 5. Post-activation sync
            if (typeof updateCrewDatalists === 'function') updateCrewDatalists();

            const aircraftReg = (tailNumber && tailNumber !== 'TBA' && tailNumber !== '-') 
                ? tailNumber 
                : (document.getElementById('view-reg')?.innerText || '').trim();

            if (aircraftReg && aircraftReg !== '-' && aircraftReg !== 'TBA' && typeof window.fetchAircraftDefects === 'function') {
                try {
                    window.fetchAircraftDefects(aircraftReg);
                } catch (e) {
                    console.warn("[Defects Fetch Warning]", e);
                }
            }

            hideModalLoader();

            // 6. Present Success Modal via createModal
            if (typeof createModal === 'function') {
                createModal({
                    title: 'OFP Activated',
                    message: `Flight plan for <strong>${flightNum}</strong> (${dateStr}) has been successfully imported and activated.`,
                    icon: '✅',
                    type: 'info',
                    confirmText: 'OK',
                    compact: true
                });
            }

        } catch (error) {
            hideModalLoader();
            console.error("OFP Import Error:", error);

            if (typeof createModal === 'function') {
                createModal({
                    title: 'Import Failed',
                    message: error.message || "Failed to import and activate OFP.",
                    type: 'error',
                    icon: '⚠️',
                    confirmText: 'Close',
                    compact: true
                });
            } else {
                alert("Error importing OFP: " + error.message);
            }
        }
    };

    window.previewOFPFromSkyplan = async function(flightId, flightNum, dateStr, tailNumber = '') {
        let pdfUrl = null;
        let downloadedBytes = null;

        const cleanupUrl = () => {
            if (pdfUrl) {
                URL.revokeObjectURL(pdfUrl);
                pdfUrl = null;
            }
        };

        showModalLoader("Loading OFP", `Fetching flight plan for <strong>${flightNum || 'Flight'}</strong> (${dateStr || ''})...`);

        try {
            let pdfBlob = null;
            let isFinalized = false;
            let isCached = false;

            // 1. Offline Cache Check
            const tryReadOffline = async () => {
                if (typeof getPdfFromOfflineCache !== 'function') return null;
                try {
                    const cached = await getPdfFromOfflineCache(flightId, flightNum, dateStr);
                    if (cached && cached.pdfBytes && (cached.pdfBytes.byteLength || cached.pdfBytes.length || 0) > 500) {
                        return cached;
                    }
                } catch (e) {
                    console.warn("[Offline Cache Read Warning]", e);
                }
                return null;
            };

            if (!navigator.onLine) {
                const cached = await tryReadOffline();
                if (cached) {
                    downloadedBytes = cached.pdfBytes;
                    pdfBlob = new Blob([cached.pdfBytes], { type: 'application/pdf' });
                    isFinalized = Boolean(cached.isFinalized);
                    isCached = true;
                }
            }

            // 2. Fetch from Skyplan API
            if (!pdfBlob) {
                const token = typeof getValidSkyplanToken === 'function' ? await getValidSkyplanToken().catch(() => null) : null;
                if (typeof fetchSkyplanOFPBytes !== 'function') {
                    throw new Error("Skyplan download service is unavailable.");
                }

                const result = await fetchSkyplanOFPBytes(flightId, token, flightNum, dateStr);
                if (result && result.pdfBytes && (result.pdfBytes.byteLength || result.pdfBytes.length || 0) > 500) {
                    downloadedBytes = result.pdfBytes;
                    isFinalized = Boolean(result.isFinalized);
                    isCached = Boolean(result.isCached);
                    pdfBlob = new Blob([result.pdfBytes], { type: 'application/pdf' });
                } else {
                    throw new Error("Unable to retrieve valid OFP PDF data.");
                }
            }

            if (!pdfBlob || pdfBlob.size < 500) {
                throw new Error("Document data is empty or corrupt.");
            }

            pdfUrl = URL.createObjectURL(pdfBlob);

            let statusTag = '';
            if (isCached) {
                statusTag = ' <span style="color: #ffb300; font-size: 11px; font-weight: bold; margin-left: 8px;">⚡Offline Cache</span>';
            } else if (isFinalized) {
                statusTag = ' <span style="color: var(--success, #32d74b); font-size: 11px; font-weight: bold; margin-left: 8px;">✔ (Finalized)</span>';
            }

            const bodyHTML = `
                <div style="width: 100%; height: 75vh; position: relative; background: var(--bg, #000); border-radius: 8px; overflow: hidden;">
                    <object data="${pdfUrl}" type="application/pdf" style="width: 100%; height: 100%; border: none;">
                        <iframe src="${pdfUrl}" style="width: 100%; height: 100%; border: none;"></iframe>
                    </object>
                </div>
            `;

            // Dismiss loader before opening the preview viewer
            hideModalLoader();

            const modalConfig = {
                title: `${flightNum || 'FLT'} (${dateStr || ''})${statusTag}`,
                bodyHTML: bodyHTML,
                maxWidth: '92%',
                compact: true
            };

            if (isFinalized) {
                modalConfig.confirmText = 'Close';
                modalConfig.cancelText = 'Open Fullscreen';
                modalConfig.onCancel = () => window.open(pdfUrl, '_blank');
                modalConfig.onConfirm = () => cleanupUrl();
            } else {
                modalConfig.confirmText = 'Activate OFP';
                modalConfig.cancelText = 'Close';
                modalConfig.onConfirm = () => {
                    cleanupUrl();
                    // Pass downloaded bytes directly to avoid a duplicate network request
                    if (typeof importOFPFromSkyplan === 'function') {
                        importOFPFromSkyplan(flightId, flightNum, dateStr, tailNumber, downloadedBytes);
                    }
                };
                modalConfig.onCancel = () => cleanupUrl();
            }

            if (typeof createModal === 'function') {
                createModal(modalConfig);
            }

        } catch (error) {
            cleanupUrl();
            hideModalLoader();
            console.error("Preview failed:", error);
            
            if (typeof createModal === 'function') {
                createModal({
                    title: 'Preview Failed',
                    message: error.message || "Failed to load OFP preview.",
                    type: 'error',
                    icon: '⚠️',
                    confirmText: 'OK',
                    compact: true
                });
            } else {
                alert(error.message || "Failed to load OFP preview.");
            }
        }
    };

    window.filterAssignedFlightsTable = function() {
        const query = (document.getElementById('assigned-search-text')?.value || '').toLowerCase().trim();
        const rows = document.querySelectorAll('#assigned-flights-container tbody tr');

        rows.forEach(row => {
            const text = row.innerText.toLowerCase();
            row.style.display = text.includes(query) ? '' : 'none';
        });
    };

})();