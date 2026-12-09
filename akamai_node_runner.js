// akamai_node_runner.js
// Runs the Akamai telemetry script in Node.js environment with fake browser globals
// then extracts real sensor_data

const fs = require('fs');
const { createHash, randomBytes } = require('crypto');

// === Minimal browser environment shim ===
const WIN_WIDTH = 1920;
const WIN_HEIGHT = 1080;
const INNER_WIDTH = 1920;
const INNER_HEIGHT = 1040;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// canvas shim
function makeCanvas() {
    return {
        getContext: () => ({
            fillText: () => {},
            measureText: () => ({ width: 123.45678901 }),
            getImageData: (x,y,w,h) => ({ data: new Uint8ClampedArray(w*h*4).fill(128) }),
            fillRect: () => {},
            beginPath: () => {},
            arc: () => {},
            fill: () => {},
            clearRect: () => {},
            drawImage: () => {},
            putImageData: () => {},
            createImageData: (w,h) => ({ data: new Uint8ClampedArray(w*h*4) }),
            font: '',
            fillStyle: '',
            textBaseline: '',
        }),
        toDataURL: () => 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
        width: 300,
        height: 150,
    };
}

// WebGL shim
function makeWebGLContext() {
    return {
        getExtension: () => null,
        getParameter: (p) => {
            if (p === 0x1F00) return 'WebKit'; // VENDOR
            if (p === 0x1F01) return 'WebKit WebGL'; // RENDERER  
            if (p === 0x1F02) return 'WebGL 1.0'; // VERSION
            if (p === 7936) return 'ATI Technologies Inc.';
            return null;
        },
        getShaderPrecisionFormat: () => ({ precision: 23, rangeMax: 127, rangeMin: 127 }),
        getSupportedExtensions: () => ['OES_texture_float', 'WEBGL_lose_context'],
    };
}

// PerformanceObserver shim
class PerformanceObserver {
    constructor(cb) {}
    observe() {}
    disconnect() {}
}

// Minimal window shim
const window = {
    // navigator
    navigator: {
        userAgent: UA,
        platform: 'Win32',
        language: 'es-ES',
        languages: ['es-ES', 'es', 'en'],
        cookieEnabled: true,
        doNotTrack: null,
        hardwareConcurrency: 8,
        deviceMemory: 8,
        onLine: true,
        maxTouchPoints: 0,
        mimeTypes: { length: 5 },
        plugins: { length: 5 },
        vendor: 'Google Inc.',
        productSub: '20030107',
        permissions: { query: async () => ({ state: 'denied' }) },
        connection: { type: 'unknown', rtt: 50 },
    },
    // screen
    screen: {
        width: WIN_WIDTH,
        height: WIN_HEIGHT,
        availWidth: INNER_WIDTH,
        availHeight: INNER_HEIGHT,
        colorDepth: 24,
        pixelDepth: 24,
    },
    // geometry
    innerWidth: INNER_WIDTH,
    innerHeight: INNER_HEIGHT,
    outerWidth: WIN_WIDTH,
    outerHeight: WIN_HEIGHT,
    devicePixelRatio: 1,
    // timing
    performance: {
        now: () => Date.now() - global.__pageStartTs,
        timing: { navigationStart: global.__pageStartTs },
        getEntriesByType: () => [],
    },
    // document
    document: {
        title: 'Área privada - Movistar',
        referrer: '',
        characterSet: 'UTF-8',
        charset: 'UTF-8',
        cookie: '',
        documentElement: { lang: 'es' },
        querySelector: () => ({ value: '', checked: false, tagName: 'INPUT', type: 'text' }),
        querySelectorAll: () => [],
        getElementsByTagName: () => [],
        getElementById: () => null,
        createElement: (tag) => {
            if (tag === 'canvas') return makeCanvas();
            return { style: {}, setAttribute: () => {}, getAttribute: () => null };
        },
        createElementNS: () => ({ getAttribute: () => null }),
        body: { scrollTop: 0, scrollLeft: 0 },
        head: {},
    },
    // location
    location: { href: 'https://t3.movistar.es/segu-loginApp/#/accessUserPass', hostname: 't3.movistar.es' },
    // events
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => {},
    // canvas
    HTMLCanvasElement: { prototype: { getContext: makeCanvas().getContext } },
    // audio
    AudioContext: null,
    webkitAudioContext: null,
    // storage
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    // misc
    self: null, // set below
    top: null,
    parent: null,
    closed: false,
    frames: [],
    history: { length: 1 },
    PerformanceObserver,
    requestAnimationFrame: (cb) => setTimeout(cb, 16),
    clearTimeout,
    setTimeout,
    setInterval,
    clearInterval,
    Math,
    Date,
    JSON,
    Object,
    Array,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    TypeError,
    Promise,
    Symbol,
    Map,
    Set,
    WeakMap,
    WeakSet,
    Uint8Array,
    Uint8ClampedArray,
    Int32Array,
    Float32Array,
    Float64Array,
    ArrayBuffer,
    DataView,
    Blob: null,
    File: null,
    FormData: null,
    XMLHttpRequest: null,
    fetch: null,
    WebSocket: null,
    Worker: null,
    SharedWorker: null,
    WebGLRenderingContext: { prototype: {} },
    // Indexing
    0: null,
};
window.self = window;
window.top = window;
window.parent = window;

// Set global __pageStartTs
global.__pageStartTs = Date.now() - 3200;

// Make global context look like browser
const globalProps = Object.keys(window);
for (const k of globalProps) {
    if (!(k in global)) global[k] = window[k];
}

// Override cN (the window reference used in Akamai's code)
global.cN = window;
global.window = window;
global.document = window.document;
global.navigator = window.navigator;
global.screen = window.screen;
global.location = window.location;

// Intercept XHR/fetch to capture sensor_data POSTs
const captured = [];
global.XMLHttpRequest = class {
    constructor() {
        this.readyState = 0;
        this.status = 200;
        this.responseText = '{"success":true}';
        this.onreadystatechange = null;
        this._headers = {};
        this._method = '';
        this._url = '';
        this._body = null;
    }
    open(method, url) {
        this._method = method;
        this._url = url;
    }
    setRequestHeader(k, v) { this._headers[k] = v; }
    send(body) {
        this._body = body;
        if (this._url && this._url.includes('hZ0DYMXcKwWq')) {
            captured.push({ url: this._url, method: this._method, body: body });
            console.error('CAPTURED_POST:' + JSON.stringify({ url: this._url, body: body }));
        }
        // Simulate async response
        this.readyState = 4;
        this.status = 201;
        if (this.onreadystatechange) {
            setTimeout(() => {
                if (this.onreadystatechange) this.onreadystatechange();
            }, 100);
        }
    }
    getAllResponseHeaders() { return 'content-type: application/json\r\n'; }
    getResponseHeader(h) { return h === 'content-type' ? 'application/json' : null; }
};

// Read script from args or default path
const scriptPath = process.argv[2] || 'akamai_script.js';
let scriptSrc;
try {
    scriptSrc = fs.readFileSync(scriptPath, 'utf-8');
} catch(e) {
    console.error('Failed to read script:', e.message);
    process.exit(1);
}

// Execute the Akamai script
try {
    eval(scriptSrc);
} catch(e) {
    if (!e.message.includes('is not defined') && !e.message.includes('is not a function')) {
        console.error('Script eval error:', e.message);
    }
}

// Wait for telemetry to be posted, then print captured payloads
setTimeout(() => {
    // Try to call bmak.form_submit() if available
    if (global.bmak && typeof global.bmak.form_submit === 'function') {
        console.error('Calling bmak.form_submit()');
        try { global.bmak.form_submit(); } catch(e) { console.error('form_submit error:', e.message); }
    }
    
    setTimeout(() => {
        if (captured.length > 0) {
            console.log(JSON.stringify(captured));
        } else {
            // Try get_telemetry if available
            if (global.bmak && typeof global.bmak.get_telemetry === 'function') {
                try {
                    const t = global.bmak.get_telemetry();
                    console.error('get_telemetry returned:', t ? t.slice(0,100) : 'null');
                    console.log(JSON.stringify([{ url: 'get_telemetry', body: t }]));
                } catch(e) {
                    console.error('get_telemetry error:', e.message);
                }
            } else {
                console.log('[]');
            }
        }
        process.exit(0);
    }, 3000);
}, 2000);
