# -*- coding: utf-8 -*-
"""
Pure Requests + Headless Node VM Akamai Bot Manager v3 Solver (Zero Browser)
Default Target: https://t3.movistar.es/segu-loginApp/#/accessUserPass
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, unquote

from curl_cffi import requests

DEFAULT_TARGET_URL = "https://t3.movistar.es/segu-loginApp/#/accessUserPass"
DEFAULT_ENTRY_URL = "https://www.movistar.es/auth/login?redirect=https%3A%2F%2Fwww.movistar.es%2F"
DEFAULT_TELEMETRY_PATH = "/hZ0DYMXcKwWq/E6vDVMJ7jO/2f/kYuO8wk0SzcS8r/c3wSdn5v/HD/lBVEMjaw4"

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
)
DEFAULT_SEC_CH_UA = '"Not;A=Brand";v="8", "Chromium";v="150", "Google Chrome";v="150"'
DEFAULT_CHROME_MAJOR = "150"
DEFAULT_CHROME_FULL = "150.0.0.0"
DEFAULT_NOT_BRAND = "Not;A=Brand"
DEFAULT_NOT_BRAND_VER = "8"
DEFAULT_IMPERSONATE = "chrome150"

VM_RUNTIME_JS = r'''const fs = require('fs');
const readline = require('readline');
const crypto = require('crypto');

process.on('uncaughtException', () => {});

const _origFnToString = Function.prototype.toString;
const _nativeFnStrings = new WeakMap();
const _nativeToString = {
    toString() {
        if (typeof this !== 'function') {
            return _origFnToString.call(this);
        }
        if (_nativeFnStrings.has(this)) {
            return _nativeFnStrings.get(this);
        }
        return _origFnToString.call(this);
    }
}.toString;
_nativeFnStrings.set(_nativeToString, 'function toString() { [native code] }');
Function.prototype.toString = _nativeToString;

function makeNativeFn(name, impl, forceCtor = false) {
    if (forceCtor) {
        const c = function (...args) {
            return impl.apply(this, args);
        };
        try { Object.defineProperty(c, 'name', { value: name, configurable: true }); } catch (e) {}
        _nativeFnStrings.set(c, `function ${name}() { [native code] }`);
        return c;
    }
    const fn = {
        [name](...args) {
            return impl.apply(this, args);
        }
    }[name];
    _nativeFnStrings.set(fn, `function ${name}() { [native code] }`);
    return fn;
}

function defineNativeGetter(target, prop, getterFn) {
    const desc = Object.getOwnPropertyDescriptor({
        get [prop]() {
            return getterFn.call(this);
        }
    }, prop);
    _nativeFnStrings.set(desc.get, `function get ${prop}() { [native code] }`);
    Object.defineProperty(target, prop, {
        get: desc.get,
        enumerable: true,
        configurable: true,
    });
}

function defineNativeGetSet(target, prop, getterFn, setterFn) {
    const desc = Object.getOwnPropertyDescriptor({
        get [prop]() { return getterFn.call(this); },
        set [prop](v) { return setterFn.call(this, v); },
    }, prop);
    _nativeFnStrings.set(desc.get, `function get ${prop}() { [native code] }`);
    _nativeFnStrings.set(desc.set, `function set ${prop}() { [native code] }`);
    Object.defineProperty(target, prop, {
        get: desc.get,
        set: desc.set,
        enumerable: true,
        configurable: true,
    });
}

function tagProtoMethodsNative(proto) {
    if (!proto) return;
    for (const k of Object.getOwnPropertyNames(proto)) {
        if (k === 'constructor') continue;
        const d = Object.getOwnPropertyDescriptor(proto, k);
        if (!d) continue;
        if (typeof d.value === 'function' && !_nativeFnStrings.has(d.value)) {
            _nativeFnStrings.set(d.value, `function ${k}() { [native code] }`);
        }
        if (typeof d.get === 'function' && !_nativeFnStrings.has(d.get)) {
            _nativeFnStrings.set(d.get, `function get ${k}() { [native code] }`);
        }
        if (typeof d.set === 'function' && !_nativeFnStrings.has(d.set)) {
            _nativeFnStrings.set(d.set, `function set ${k}() { [native code] }`);
        }
    }
}

const initData = JSON.parse(fs.readFileSync(process.argv[2], 'utf-8'));

// ---------------------------------------------------------------------------
// Browser family. The sensor must describe the SAME browser as the User-Agent
// header and the TLS fingerprint, otherwise Akamai accepts the POST (HTTP 201)
// and silently refuses to flip _abck off ~-1~.
// ---------------------------------------------------------------------------
const browserFamily = String(initData.browser || 'chrome').toLowerCase();
const isFirefox = browserFamily === 'firefox';
const isSafari = browserFamily === 'safari';
let currentCookieHeader = initData.cookie_str || `_abck=${initData.abck || ''}; bm_sz=${initData.bm_sz || ''}`;

const targetUrlStr = initData.target_url || 'https://t3.movistar.es/segu-loginApp/#/accessUserPass';
const parsedUrl = new URL(targetUrlStr);

const listeners = {};
const registerListener = () => (event, handler) => {
    if (typeof handler !== 'function') return;
    if (!listeners[event]) listeners[event] = [];
    listeners[event].push(handler);
};
const removeListener = () => (event, handler) => {
    if (!listeners[event]) return;
    listeners[event] = listeners[event].filter((h) => h !== handler);
};

global.__pageStartTs = Date.now() - 150;

const locationObj = {
    href: targetUrlStr,
    protocol: parsedUrl.protocol,
    host: parsedUrl.host,
    hostname: parsedUrl.hostname,
    port: parsedUrl.port,
    pathname: parsedUrl.pathname,
    search: parsedUrl.search,
    hash: parsedUrl.hash,
    origin: parsedUrl.origin,
    ancestorOrigins: { length: 0 },
    assign: () => {},
    replace: () => {},
    reload: () => {},
    toString: () => targetUrlStr,
};

// Realistic installed Windows font metric scale factors (0 = missing -> fallback)
const WIN_FONT_FACTORS = {
    'arial': 0.992,
    'arial black': 1.245,
    'calibri': 0.915,
    'cambria': 0.968,
    'candara': 0.942,
    'comic sans ms': 1.073,
    'consolas': 1.158,
    'constantia': 0.954,
    'corbel': 0.928,
    'courier new': 1.192,
    'ebrima': 1.011,
    'franklin gothic medium': 0.976,
    'gabriola': 0.865,
    'gadugi': 1.008,
    'georgia': 1.037,
    'impact': 0.884,
    'ink free': 0.947,
    'javanesetext': 1.021,
    'leelawadee ui': 0.985,
    'lucida console': 1.116,
    'lucida sans unicode': 1.044,
    'malgun gothic': 1.062,
    'microsoft himalaya': 0.842,
    'microsoft jhenghei': 1.055,
    'microsoft new tai lue': 1.019,
    'microsoft phagspa': 0.997,
    'microsoft sans serif': 0.988,
    'microsoft tai le': 1.013,
    'microsoft yahei': 1.051,
    'microsoft yi baiti': 0.879,
    'mingliu-extb': 1.095,
    'mongolian baiti': 0.892,
    'mv boli': 1.031,
    'myanmar text': 1.024,
    'nirmala ui': 1.016,
    'palatino linotype': 1.029,
    'segoe mdl2 assets': 1.104,
    'segoe print': 1.138,
    'segoe script': 1.174,
    'segoe ui': 0.979,
    'segoe ui emoji': 1.142,
    'segoe ui historic': 0.982,
    'segoe ui symbol': 1.027,
    'simsun': 1.088,
    'sitka': 0.973,
    'sylfaen': 0.964,
    'symbol': 0.948,
    'tahoma': 0.996,
    'times new roman': 0.924,
    'trebuchet ms': 0.981,
    'verdana': 1.124,
    'webdings': 1.162,
    'wingdings': 1.186,
    'yu gothic': 1.069,
};

function computeFontSpec(fontStr, defaultSize = 72) {
    const raw = String(fontStr || 'sans-serif');
    const sizeMatch = raw.match(/(\d+(?:\.\d+)?)\s*px/i);
    const px = sizeMatch ? parseFloat(sizeMatch[1]) : defaultSize;
    const cleaned = raw.replace(/\d+(?:\.\d+)?\s*px/gi, '').trim();
    const parts = cleaned.split(',').map((s) => s.replace(/['"]/g, '').trim().toLowerCase()).filter(Boolean);

    let generic = 'sans-serif';
    for (let i = parts.length - 1; i >= 0; i--) {
        if (parts[i] === 'serif' || parts[i] === 'sans-serif' || parts[i] === 'monospace' || parts[i] === 'cursive' || parts[i] === 'fantasy') {
            generic = parts[i];
            break;
        }
    }

    let baseRatio = 1.0;
    let heightRatio = 1.153;
    if (generic === 'serif') {
        baseRatio = 0.92384;
        heightRatio = 1.1667;
    } else if (generic === 'monospace') {
        baseRatio = 1.17898;
        heightRatio = 1.0694;
    }

    for (const fam of parts) {
        if (fam in WIN_FONT_FACTORS) {
            return { factor: WIN_FONT_FACTORS[fam], px, heightRatio };
        }
    }
    return { factor: baseRatio, px, heightRatio };
}

function measureElementBox(el) {
    const tag = el.tagName;
    const ff = (el.style && el.style.fontFamily) || 'sans-serif';
    const fsMatch = String((el.style && el.style.fontSize) || '').match(/(\d+(?:\.\d+)?)/);
    const px = fsMatch ? parseFloat(fsMatch[1]) : 16;
    const text = el.textContent || el.innerText || '';
    if (text && (tag === 'SPAN' || tag === 'DIV')) {
        const spec = computeFontSpec(`${px}px ${ff}`, px);
        if (px === 72 && text.startsWith('abcdefghijklmnopqrstuvwxyz0123')) {
            const lower = ff.toLowerCase().trim();
            if (lower === 'sans-serif') return { w: 1313, h: 83 };
            if (lower === 'serif') return { w: 1213, h: 84 };
            if (lower === 'monospace') return { w: 1548, h: 77 };
        }
        const w = Math.round(text.length * px * 0.5065 * spec.factor);
        const h = Math.round(px * spec.heightRatio);
        return { w, h };
    }
    if (tag === 'INPUT') {
        return { w: 280, h: 44 };
    }
    return { w: el._w || 250, h: el._h || 45 };
}

// WebGL1 + WebGL2 enum map (matches Chrome ANGLE D3D11 Intel(R) UHD Graphics 630)
const GL_CONSTANTS = {
    DEPTH_BUFFER_BIT: 256, STENCIL_BUFFER_BIT: 1024, COLOR_BUFFER_BIT: 16384,
    POINTS: 0, LINES: 1, LINE_LOOP: 2, LINE_STRIP: 3, TRIANGLES: 4, TRIANGLE_STRIP: 5, TRIANGLE_FAN: 6,
    ZERO: 0, ONE: 1, SRC_COLOR: 768, ONE_MINUS_SRC_COLOR: 769, SRC_ALPHA: 770, ONE_MINUS_SRC_ALPHA: 771,
    DST_ALPHA: 772, ONE_MINUS_DST_ALPHA: 773, DST_COLOR: 774, ONE_MINUS_DST_COLOR: 775,
    ARRAY_BUFFER: 34962, ELEMENT_ARRAY_BUFFER: 34963, STATIC_DRAW: 35044, DYNAMIC_DRAW: 35048,
    VERTEX_SHADER: 35633, FRAGMENT_SHADER: 35632,
    BYTE: 5120, UNSIGNED_BYTE: 5121, SHORT: 5122, UNSIGNED_SHORT: 5123, INT: 5124, UNSIGNED_INT: 5125, FLOAT: 5126,
    RGBA: 6408, RGB: 6407, ALPHA: 6406, TEXTURE_2D: 3553,
    VENDOR: 7936, RENDERER: 7937, VERSION: 7938, SHADING_LANGUAGE_VERSION: 35724, EXTENSIONS: 7939,
    ALIASED_LINE_WIDTH_RANGE: 33902, ALIASED_POINT_SIZE_RANGE: 33901,
    MAX_TEXTURE_SIZE: 3379, MAX_VIEWPORT_DIMS: 3386,
    MAX_RENDERBUFFER_SIZE: 34024, MAX_CUBE_MAP_TEXTURE_SIZE: 34076,
    MAX_VERTEX_ATTRIBS: 34921, MAX_TEXTURE_IMAGE_UNITS: 34930,
    MAX_VERTEX_UNIFORM_VECTORS: 36347, MAX_VARYING_VECTORS: 36348, MAX_FRAGMENT_UNIFORM_VECTORS: 36349,
    MAX_VERTEX_TEXTURE_IMAGE_UNITS: 35660, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 35661,
    MAX_TEXTURE_LOD_BIAS: 34045, MAX_VERTEX_UNIFORM_BLOCKS: 35371, MAX_FRAGMENT_UNIFORM_BLOCKS: 35373,
    MAX_COMBINED_UNIFORM_BLOCKS: 35374, MAX_UNIFORM_BUFFER_BINDINGS: 35375, UNIFORM_BUFFER_OFFSET_ALIGNMENT: 35380,
    MAX_VERTEX_OUTPUT_COMPONENTS: 37154, MAX_VARYING_COMPONENTS: 35659, MAX_FRAGMENT_INPUT_COMPONENTS: 37157,
    MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS: 35978,
    MIN_PROGRAM_TEXEL_OFFSET: 35076, MAX_PROGRAM_TEXEL_OFFSET: 35077,
    SUBPIXEL_BITS: 3408, RED_BITS: 3410, GREEN_BITS: 3411, BLUE_BITS: 3412, ALPHA_BITS: 3413,
    DEPTH_BITS: 3414, STENCIL_BITS: 3415, SAMPLES: 32937, SAMPLE_BUFFERS: 32936,
    MAX_SAMPLES: 36183, MAX_COLOR_ATTACHMENTS: 36063, MAX_DRAW_BUFFERS: 34852,
    MAX_ELEMENTS_VERTICES: 33000, MAX_ELEMENTS_INDICES: 33001,
    UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246,
};

const GL_SUPPORTED_EXTENSIONS_V1 = [
    'ANGLE_instanced_arrays', 'EXT_blend_minmax', 'EXT_clip_control', 'EXT_color_buffer_half_float',
    'EXT_depth_clamp', 'EXT_disjoint_timer_query', 'EXT_float_blend', 'EXT_frag_depth',
    'EXT_polygon_offset_clamp', 'EXT_shader_texture_lod', 'EXT_texture_compression_bptc',
    'EXT_texture_compression_rgtc', 'EXT_texture_filter_anisotropic', 'EXT_texture_mirror_clamp_to_edge',
    'EXT_sRGB', 'KHR_parallel_shader_compile', 'OES_element_index_uint', 'OES_fbo_render_mipmap',
    'OES_standard_derivatives', 'OES_texture_float', 'OES_texture_float_linear', 'OES_texture_half_float',
    'OES_texture_half_float_linear', 'OES_vertex_array_object', 'WEBGL_blend_func_extended',
    'WEBGL_color_buffer_float', 'WEBGL_compressed_texture_s3tc', 'WEBGL_compressed_texture_s3tc_srgb',
    'WEBGL_debug_renderer_info', 'WEBGL_debug_shaders', 'WEBGL_depth_texture', 'WEBGL_draw_buffers',
    'WEBGL_lose_context', 'WEBGL_multi_draw', 'WEBGL_polygon_mode'
];
const GL_SUPPORTED_EXTENSIONS_V2 = [
    'EXT_clip_control', 'EXT_color_buffer_float', 'EXT_color_buffer_half_float', 'EXT_depth_clamp',
    'EXT_disjoint_timer_query_webgl2', 'EXT_float_blend', 'EXT_polygon_offset_clamp', 'EXT_render_snorm',
    'EXT_texture_compression_bptc', 'EXT_texture_compression_rgtc', 'EXT_texture_filter_anisotropic',
    'EXT_texture_mirror_clamp_to_edge', 'EXT_texture_norm16', 'KHR_parallel_shader_compile',
    'NV_shader_noperspective_interpolation', 'OES_draw_buffers_indexed', 'OES_sample_variables',
    'OES_shader_multisample_interpolation', 'OES_texture_float_linear', 'OVR_multiview2',
    'WEBGL_blend_func_extended', 'WEBGL_clip_cull_distance', 'WEBGL_compressed_texture_s3tc',
    'WEBGL_compressed_texture_s3tc_srgb', 'WEBGL_debug_renderer_info', 'WEBGL_debug_shaders',
    'WEBGL_lose_context', 'WEBGL_multi_draw', 'WEBGL_polygon_mode', 'WEBGL_provoking_vertex'
];

function buildMinimalPng(width, height, seedStr) {
    const w = Math.max(1, Math.min(300, width | 0 || 250));
    const h = Math.max(1, Math.min(150, height | 0 || 60));
    const digest = crypto.createHash('sha256').update(seedStr + `|${w}x${h}`).digest();
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(w, 0);
    ihdr.writeUInt32BE(h, 4);
    ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    const rawChunk = (type, data) => {
        const b = Buffer.alloc(4 + 4 + data.length + 4);
        b.writeUInt32BE(data.length, 0);
        b.write(type, 4, 4, 'ascii');
        data.copy(b, 8);
        let c = 0xffffffff;
        for (let i = 4; i < 8 + data.length; i++) {
            c ^= b[i];
            for (let k = 0; k < 8; k++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
        }
        b.writeUInt32BE((c ^ 0xffffffff) >>> 0, 8 + data.length);
        return b;
    };
    const zlib = require('zlib');
    const scanlines = Buffer.alloc(Math.min(h, 16) * (1 + Math.min(w, 32) * 4));
    for (let y = 0; y < Math.min(h, 16); y++) {
        const off = y * (1 + Math.min(w, 32) * 4);
        scanlines[off] = 0;
        for (let x = 0; x < Math.min(w, 32); x++) {
            const pxOff = off + 1 + x * 4;
            scanlines[pxOff] = digest[(x + y) % 32];
            scanlines[pxOff + 1] = digest[(x * 3 + y + 5) % 32];
            scanlines[pxOff + 2] = digest[(x + y * 7 + 11) % 32];
            scanlines[pxOff + 3] = 255;
        }
    }
    const idat = zlib.deflateSync(scanlines);
    const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
    return 'data:image/png;base64,' + Buffer.concat([
        sig,
        rawChunk('IHDR', ihdr),
        rawChunk('IDAT', idat),
        rawChunk('IEND', Buffer.alloc(0))
    ]).toString('base64');
}

function WebGLRenderingContext() {}
WebGLRenderingContext.prototype = {
    getSupportedExtensions: makeNativeFn('getSupportedExtensions', function () {
        return (this._isWebGL2 ? GL_SUPPORTED_EXTENSIONS_V2 : GL_SUPPORTED_EXTENSIONS_V1).slice();
    }),
    getContextAttributes: makeNativeFn('getContextAttributes', function () {
        return {
            alpha: true, antialias: true, depth: true, failIfMajorPerformanceCaveat: false,
            powerPreference: 'default', premultipliedAlpha: true, preserveDrawingBuffer: false,
            stencil: false, desynchronized: false, xrCompatible: false
        };
    }),
    isContextLost: makeNativeFn('isContextLost', function () { return false; }),
    getExtension: makeNativeFn('getExtension', function (name) {
        if (!name) return null;
        if (name === 'WEBGL_compressed_texture_pvrtc' || name === 'WEBKIT_WEBGL_compressed_texture_pvrtc') return null;
        if (name === 'WEBGL_debug_renderer_info') {
            return { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 };
        }
        if (name === 'WEBGL_lose_context') {
            return { loseContext: makeNativeFn('loseContext', () => {}), restoreContext: makeNativeFn('restoreContext', () => {}) };
        }
        const sup = this._isWebGL2 ? GL_SUPPORTED_EXTENSIONS_V2 : GL_SUPPORTED_EXTENSIONS_V1;
        if (sup.includes(name) || name.startsWith('WEBGL_') || name.startsWith('EXT_') || name.startsWith('OES_')) {
            return {};
        }
        return null;
    }),
    getParameter: makeNativeFn('getParameter', function (p) {
        switch (p) {
            case 0x9245: return isFirefox ? 'Intel' : 'Google Inc. (Intel)';
            case 0x9246: return 'ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)';
            case 7936: return 'WebKit';
            case 7937: return 'WebKit WebGL';
            case 7938: return this._isWebGL2
                ? (isFirefox ? 'WebGL 2.0 (OpenGL ES 3.0)' : 'WebGL 2.0 (OpenGL ES 3.0 Chromium)')
                : (isFirefox ? 'WebGL 1.0 (OpenGL ES 2.0)' : 'WebGL 1.0 (OpenGL ES 2.0 Chromium)');
            case 35724: return this._isWebGL2
                ? (isFirefox ? 'WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0)' : 'WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)')
                : (isFirefox ? 'WebGL GLSL ES 1.00 (OpenGL ES GLSL ES 1.0)' : 'WebGL GLSL ES 1.00 (OpenGL ES GLSL ES 1.0 Chromium)');
            case 35660: return 16;
            case 36348: return 30;
            case 35371: return 12;
            case 37154: return 120;
            case 35659: return 120;
            case 35978: return 128;
            case 33902: return new Float32Array([1, 1]);
            case 33901: return new Float32Array([1, 1024]);
            case 34930: return 16;
            case 35373: return 12;
            case 37157: return 120;
            case 35076: return -8;
            case 35077: return 7;
            case 3386:  return new Int32Array([32767, 32767]);
            case 3379:  return 16384;
            case 35661: return 32;
            case 34045: return 15;
            case 35375: return 72;
            case 35380: return 256;
            case 35374: return 84;
            case 34024: return 16384;
            case 34076: return 16384;
            case 34921: return 16;
            case 36347: return 4096;
            case 36349: return 1024;
            case 3408:  return 4;
            case 3410: case 3411: case 3412: case 3413: return 8;
            case 3414:  return 24;
            case 3415:  return 8;
            case 36183: return 8;
            case 36063: return 8;
            case 34852: return 8;
            case 33000: case 33001: return 2147483647;
            default: return 0;
        }
    }),
    getShaderPrecisionFormat: makeNativeFn('getShaderPrecisionFormat', function (shaderType, precType) {
        if (precType === 36339 || precType === 36340 || precType === 36341) {
            return { rangeMin: 31, rangeMax: 30, precision: 0 };
        }
        return { rangeMin: 127, rangeMax: 127, precision: 23 };
    }),
    createBuffer: makeNativeFn('createBuffer', () => ({})),
    bindBuffer: makeNativeFn('bindBuffer', () => {}),
    bufferData: makeNativeFn('bufferData', function (t, d) { this._glOps += `|bd:${d ? d.length : 0}`; }),
    createProgram: makeNativeFn('createProgram', () => ({ _u: {} })),
    createShader: makeNativeFn('createShader', (t) => ({ t })),
    shaderSource: makeNativeFn('shaderSource', function (s, src) { this._glOps += `|ss:${String(src).length}`; this.canvas._drawSeed += `|gl:${String(src).slice(0, 80)}`; }),
    compileShader: makeNativeFn('compileShader', () => {}),
    getShaderParameter: makeNativeFn('getShaderParameter', () => true),
    getProgramParameter: makeNativeFn('getProgramParameter', () => true),
    getShaderInfoLog: makeNativeFn('getShaderInfoLog', () => ''),
    getProgramInfoLog: makeNativeFn('getProgramInfoLog', () => ''),
    attachShader: makeNativeFn('attachShader', () => {}),
    linkProgram: makeNativeFn('linkProgram', () => {}),
    useProgram: makeNativeFn('useProgram', () => {}),
    deleteShader: makeNativeFn('deleteShader', () => {}),
    deleteProgram: makeNativeFn('deleteProgram', () => {}),
    deleteBuffer: makeNativeFn('deleteBuffer', () => {}),
    drawArrays: makeNativeFn('drawArrays', function (m, f, c) { this._glOps += `|da:${m}:${f}:${c}`; this.canvas._drawSeed += `|da:${m}:${c}`; }),
    drawElements: makeNativeFn('drawElements', function (m, c) { this._glOps += `|de:${m}:${c}`; this.canvas._drawSeed += `|de:${m}:${c}`; }),
    enableVertexAttribArray: makeNativeFn('enableVertexAttribArray', () => {}),
    disableVertexAttribArray: makeNativeFn('disableVertexAttribArray', () => {}),
    vertexAttribPointer: makeNativeFn('vertexAttribPointer', () => {}),
    getAttribLocation: makeNativeFn('getAttribLocation', () => 0),
    getUniformLocation: makeNativeFn('getUniformLocation', (p, n) => ({ n })),
    uniform1f: makeNativeFn('uniform1f', function (l, v) { this._glOps += `|u1f:${v}`; }),
    uniform2f: makeNativeFn('uniform2f', function (l, x, y) { this._glOps += `|u2f:${x},${y}`; this.canvas._drawSeed += `|u2:${x},${y}`; }),
    uniform4f: makeNativeFn('uniform4f', function (l, r, g, b, a) { this._glOps += `|u4f:${r},${g},${b},${a}`; }),
    clearColor: makeNativeFn('clearColor', function (r, g, b, a) { this._glOps += `|cc:${r},${g},${b},${a}`; this.canvas._drawSeed += `|cc:${r},${g},${b}`; }),
    clear: makeNativeFn('clear', function (mask) { this._glOps += `|cl:${mask}`; }),
    enable: makeNativeFn('enable', () => {}),
    disable: makeNativeFn('disable', () => {}),
    viewport: makeNativeFn('viewport', () => {}),
    readPixels: makeNativeFn('readPixels', function (x, y, w, h, fmt, typ, pixels) {
        if (!pixels) return;
        const digest = crypto.createHash('sha256').update(this._glOps + `|${w}x${h}`).digest();
        for (let i = 0; i < pixels.length; i++) {
            pixels[i] = (digest[i % 32] ^ ((i * 73) & 0xff)) & 0xff;
        }
    }),
};
Object.assign(WebGLRenderingContext.prototype, GL_CONSTANTS);
Object.defineProperty(WebGLRenderingContext.prototype, 'constructor', { value: WebGLRenderingContext, writable: true, configurable: true });
Object.assign(WebGLRenderingContext, GL_CONSTANTS);
_nativeFnStrings.set(WebGLRenderingContext, 'function WebGLRenderingContext() { [native code] }');

function WebGL2RenderingContext() {}
WebGL2RenderingContext.prototype = Object.create(WebGLRenderingContext.prototype);
Object.defineProperty(WebGL2RenderingContext.prototype, 'constructor', { value: WebGL2RenderingContext, writable: true, configurable: true });
Object.assign(WebGL2RenderingContext, GL_CONSTANTS);
_nativeFnStrings.set(WebGL2RenderingContext, 'function WebGL2RenderingContext() { [native code] }');

function makeWebGLContext(canvasEl, isWebGL2) {
    const gl = Object.create(isWebGL2 ? WebGL2RenderingContext.prototype : WebGLRenderingContext.prototype);
    gl._isWebGL2 = Boolean(isWebGL2);
    gl._glOps = isWebGL2 ? 'gl2' : 'gl1';
    gl.canvas = canvasEl;
    gl.drawingBufferWidth = canvasEl.width || 300;
    gl.drawingBufferHeight = canvasEl.height || 150;
    return gl;
}

function CanvasRenderingContext2D() {}
CanvasRenderingContext2D.prototype = {
    get fillStyle() { return this._fill; }, set fillStyle(v) { this._fill = String(v); this.canvas._drawSeed += '|fs:' + this._fill; },
    get strokeStyle() { return this._stroke; }, set strokeStyle(v) { this._stroke = String(v); this.canvas._drawSeed += '|ss:' + this._stroke; },
    get font() { return this._font; }, set font(v) { this._font = String(v); },
    get textBaseline() { return this._baseline; }, set textBaseline(v) { this._baseline = String(v); },
    get globalCompositeOperation() { return this._gco; }, set globalCompositeOperation(v) { this._gco = String(v); this.canvas._drawSeed += '|gco:' + this._gco; },
    fillRect: makeNativeFn('fillRect', function (x, y, w, h) { this.canvas._drawSeed += `|fr:${x},${y},${w},${h}`; }),
    clearRect: makeNativeFn('clearRect', function (x, y, w, h) { this.canvas._drawSeed += `|cr:${x},${y},${w},${h}`; }),
    strokeRect: makeNativeFn('strokeRect', function (x, y, w, h) { this.canvas._drawSeed += `|sr:${x},${y},${w},${h}`; }),
    fillText: makeNativeFn('fillText', function (t, x, y) { this.canvas._drawSeed += `|ft:${this._font}:${t}:${x},${y}`; }),
    strokeText: makeNativeFn('strokeText', function (t, x, y) { this.canvas._drawSeed += `|st:${this._font}:${t}:${x},${y}`; }),
    beginPath: makeNativeFn('beginPath', function () { this.canvas._drawSeed += '|bp'; }),
    closePath: makeNativeFn('closePath', function () { this.canvas._drawSeed += '|cp'; }),
    moveTo: makeNativeFn('moveTo', function (x, y) { this.canvas._drawSeed += `|mt:${x},${y}`; }),
    lineTo: makeNativeFn('lineTo', function (x, y) { this.canvas._drawSeed += `|lt:${x},${y}`; }),
    bezierCurveTo: makeNativeFn('bezierCurveTo', function (a, b, c, d, e, f) { this.canvas._drawSeed += `|bz:${a},${b},${e},${f}`; }),
    quadraticCurveTo: makeNativeFn('quadraticCurveTo', function (a, b, c, d) { this.canvas._drawSeed += `|qd:${a},${b}`; }),
    arc: makeNativeFn('arc', function (x, y, r, s, e, ccw) { this.canvas._drawSeed += `|arc:${x},${y},${r},${ccw ? 1 : 0}`; }),
    rect: makeNativeFn('rect', function (x, y, w, h) { this.canvas._drawSeed += `|rc:${x},${y},${w},${h}`; }),
    fill: makeNativeFn('fill', function (rule) { this.canvas._drawSeed += '|fl:' + (rule || ''); }),
    stroke: makeNativeFn('stroke', function () { this.canvas._drawSeed += '|sk'; }),
    clip: makeNativeFn('clip', function () { this.canvas._drawSeed += '|cl'; }),
    save: makeNativeFn('save', () => {}),
    restore: makeNativeFn('restore', () => {}),
    rotate: makeNativeFn('rotate', function (a) { this.canvas._drawSeed += `|rot:${a}`; }),
    translate: makeNativeFn('translate', function (x, y) { this.canvas._drawSeed += `|tr:${x},${y}`; }),
    scale: makeNativeFn('scale', function (x, y) { this.canvas._drawSeed += `|sc:${x},${y}`; }),
    createLinearGradient: makeNativeFn('createLinearGradient', function () {
        const c = this.canvas;
        return { addColorStop: makeNativeFn('addColorStop', (o, col) => { c._drawSeed += `|grad:${o}:${col}`; }) };
    }),
    isPointInPath: makeNativeFn('isPointInPath', (x, y) => ((x + y) % 2) === 0),
    measureText: makeNativeFn('measureText', function (t) {
        const str = String(t || '');
        const spec = computeFontSpec(this._font, 10);
        if (this._font.startsWith('72px') && str === 'mmmmmmmmmllllliii') {
            const serifRatio = 0.92384;
            return { width: Math.round(655 * (spec.factor / serifRatio)) };
        }
        const width = Number((str.length * spec.px * 0.562 * spec.factor).toFixed(4));
        return {
            width,
            actualBoundingBoxAscent: spec.px * 0.72,
            actualBoundingBoxDescent: spec.px * 0.21,
            actualBoundingBoxLeft: 0,
            actualBoundingBoxRight: width,
        };
    }),
    getImageData: makeNativeFn('getImageData', function (sx, sy, sw, sh) {
        const len = Math.max(4, ((sw | 0) * (sh | 0)) * 4);
        const data = new Uint8ClampedArray(len);
        const digest = crypto.createHash('sha256').update(this.canvas._drawSeed + `|${sx},${sy},${sw},${sh}`).digest();
        for (let i = 0; i < data.length; i++) {
            data[i] = (i % 4 === 3) ? 255 : (digest[i % 32] ^ ((i * 19) & 0xff));
        }
        return { width: sw, height: sh, data };
    }),
    putImageData: makeNativeFn('putImageData', function () { this.canvas._drawSeed += '|pid'; }),
};
tagProtoMethodsNative(CanvasRenderingContext2D.prototype);
Object.defineProperty(CanvasRenderingContext2D.prototype, 'constructor', { value: CanvasRenderingContext2D, writable: true, configurable: true });
_nativeFnStrings.set(CanvasRenderingContext2D, 'function CanvasRenderingContext2D() { [native code] }');

function makeCanvas2D(canvasEl) {
    const ctx = Object.create(CanvasRenderingContext2D.prototype);
    ctx.canvas = canvasEl;
    ctx._fill = '#000000';
    ctx._stroke = '#000000';
    ctx._font = '10px sans-serif';
    ctx._baseline = 'alphabetic';
    ctx._gco = 'source-over';
    return ctx;
}

class EventTarget {}
class Node extends EventTarget {}
class Element extends Node {}
class MockHTMLElement extends Element {}
class MockDocument extends Node {}
class HTMLDocument extends MockDocument {}
function Window() {}
Window.prototype = Object.create(EventTarget.prototype);
function Location() {}
function History() {}
function Screen() {}
function Storage() {}
function PluginArray() {}
function Plugin() {}
function MimeTypeArray() {}
function MimeType() {}
function Permissions() {}
function PermissionStatus() {}
function SpeechSynthesis() {}
function MediaDevices() {}
function NavigatorUAData() {}
function StorageManager() {}
function HTMLCanvasElement() {}
HTMLCanvasElement.prototype = Object.create(MockHTMLElement.prototype);
Object.defineProperty(HTMLCanvasElement.prototype, 'constructor', { value: HTMLCanvasElement, writable: true, configurable: true });
function HTMLIFrameElement() {}
HTMLIFrameElement.prototype = Object.create(MockHTMLElement.prototype);
Object.defineProperty(HTMLIFrameElement.prototype, 'constructor', { value: HTMLIFrameElement, writable: true, configurable: true });
Object.defineProperty(Window.prototype, 'constructor', { value: Window, writable: true, configurable: true });
function FileReader() {}

for (const Ctor of [
    EventTarget, Node, Element, MockHTMLElement, MockDocument, HTMLDocument, Window,
    Location, History, Screen, Storage, PluginArray, Plugin, MimeTypeArray, MimeType,
    Permissions, PermissionStatus, SpeechSynthesis, MediaDevices, NavigatorUAData,
    StorageManager, HTMLCanvasElement, HTMLIFrameElement, FileReader
]) {
    const nm = Ctor === MockHTMLElement ? 'HTMLElement' : (Ctor === MockDocument ? 'Document' : Ctor.name);
    _nativeFnStrings.set(Ctor, `function ${nm}() { [native code] }`);
}

function makeIframeContentWindow() {
    const w = Object.create(wins);
    w.window = w;
    w.self = w;
    w.top = wins;
    w.parent = wins;
    w.frames = w;
    return w;
}

HTMLCanvasElement.prototype.getContext = makeNativeFn('getContext', function (type) {
    if (type === '2d') return makeCanvas2D(this);
    if (type === 'webgl2') return makeWebGLContext(this, true);
    if (type === 'webgl' || type === 'experimental-webgl') return makeWebGLContext(this, false);
    return null;
});
HTMLCanvasElement.prototype.toDataURL = makeNativeFn('toDataURL', function () {
    return buildMinimalPng(this.width, this.height, this._drawSeed);
});

defineNativeGetSet(HTMLIFrameElement.prototype, 'contentWindow', function () {
    if (!this._contentWindow) this._contentWindow = makeIframeContentWindow();
    return this._contentWindow;
}, () => {});
defineNativeGetSet(HTMLIFrameElement.prototype, 'contentDocument', function () {
    return this._contentDocument || documentObj;
}, () => {});
defineNativeGetSet(HTMLIFrameElement.prototype, 'loading', function () {
    return this._loading || 'eager';
}, function (v) { this._loading = String(v || 'eager'); });
defineNativeGetSet(HTMLIFrameElement.prototype, 'src', function () {
    return this._src || 'about:blank';
}, function (v) { this._src = String(v || ''); });
defineNativeGetSet(HTMLIFrameElement.prototype, 'srcdoc', function () {
    return this._srcdoc || '';
}, function (v) { this._srcdoc = String(v || ''); });

function makeFakeElement(tag = 'div') {
    const tUpper = String(tag).toUpperCase();
    const tLower = String(tag).toLowerCase();
    const attrs = {};
    const kebabToCamel = (s) => String(s || '').replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    const rawStyle = {
        cssText: '', color: '', fontFamily: '', fontSize: '', backgroundColor: '', accentColor: '', visibility: '', position: '',
        getPropertyValue: (p) => {
            const c = kebabToCamel(p);
            return rawStyle[c] !== undefined ? String(rawStyle[c]) : (rawStyle[p] !== undefined ? String(rawStyle[p]) : '');
        },
        setProperty: (p, v) => {
            const val = v == null ? '' : String(v);
            rawStyle[kebabToCamel(p)] = val;
        },
        removeProperty: (p) => {
            const c = kebabToCamel(p);
            const prev = rawStyle[c] || '';
            delete rawStyle[c];
            return prev;
        },
        item: (i) => Object.keys(rawStyle).filter((k) => typeof rawStyle[k] === 'string' && k !== 'cssText')[i] || '',
    };
    const styleObj = new Proxy(rawStyle, {
        get(t, prop) {
            if (prop in t) return t[prop];
            if (typeof prop === 'string' && prop.includes('-')) {
                const c = kebabToCamel(prop);
                return t[c] || '';
            }
            return '';
        },
        set(t, prop, v) {
            if (prop === 'cssText') {
                const s = String(v || '');
                const fm = s.match(/font-family\s*:\s*([^;]+)/i);
                if (fm) t.fontFamily = fm[1].trim();
                const fs = s.match(/font-size\s*:\s*([^;]+)/i);
                if (fs) t.fontSize = fs[1].trim();
                const col = s.match(/(?:^|;)\s*color\s*:\s*([^;]+)/i);
                if (col) t.color = col[1].trim();
            }
            t[prop] = v;
            return true;
        }
    });

    let _innerText = '';
    let _textContent = '';
    let _innerHTML = '';

    const proto = tLower === 'canvas'
        ? HTMLCanvasElement.prototype
        : (tLower === 'iframe' ? HTMLIFrameElement.prototype : MockHTMLElement.prototype);
    const el = Object.create(proto);
    Object.defineProperties(el, Object.getOwnPropertyDescriptors({
        tagName: tUpper,
        nodeName: tUpper,
        nodeType: 1,
        ATTRIBUTE_NODE: 2,
        baseURI: locationObj.href,
        style: styleObj,
        id: '',
        name: '',
        className: '',
        type: tLower === 'input' ? 'text' : '',
        value: '',
        defaultValue: '',
        get innerHTML() { return _innerHTML; },
        set innerHTML(v) {
            _innerHTML = String(v || '');
            _innerText = _innerHTML.replace(/<[^>]*>/g, '');
            _textContent = _innerText;
        },
        get innerText() { return _innerText; },
        set innerText(v) { _innerText = String(v || ''); _textContent = _innerText; },
        get textContent() { return _textContent; },
        set textContent(v) { _textContent = String(v || ''); _innerText = _textContent; },
        width: 300,
        height: 150,
        _w: 250,
        _h: 45,
        _drawSeed: `init:${tLower}`,
        capture: undefined,
        get offsetWidth() { return measureElementBox(el).w; },
        get offsetHeight() { return measureElementBox(el).h; },
        get clientWidth() { return measureElementBox(el).w; },
        get clientHeight() { return measureElementBox(el).h; },
        get scrollWidth() { return measureElementBox(el).w; },
        get scrollHeight() { return measureElementBox(el).h; },
        setAttribute: (k, v) => {
            attrs[k] = String(v);
            if (k === 'id') el.id = String(v);
            if (k === 'name') el.name = String(v);
            if (k === 'type') el.type = String(v);
        },
        getAttribute: (k) => (k in attrs ? attrs[k] : ((k === 'id' || k === 'name' || k === 'type') && el[k] ? el[k] : null)),
        hasAttribute: (k) => (k in attrs) || ((k === 'id' || k === 'name' || k === 'type') && Boolean(el[k])),
        appendChild: (c) => c,
        removeChild: (c) => c,
        insertBefore: (c) => c,
        addEventListener: () => {},
        removeEventListener: () => {},
        getElementsByTagName: () => [],
        getBoundingClientRect: () => {
            const box = measureElementBox(el);
            return { left: 8, top: 30, right: 8 + box.w, bottom: 30 + box.h, width: box.w, height: box.h, x: 8, y: 30 };
        },
        getClientRects: () => {
            const box = measureElementBox(el);
            return [{ left: 8, top: 30, right: 8 + box.w, bottom: 30 + box.h, width: box.w, height: box.h, x: 8, y: 30 }];
        },
        focus: () => { activeEl = el; },
        blur: () => { if (activeEl === el) activeEl = documentObj.body; },
        click: () => { activeEl = el; },
        remove: () => {},
    }));

    if (tLower === 'audio' || tLower === 'video') {
        el.canPlayType = makeNativeFn('canPlayType', (mime) => {
            const s = String(mime || '').toLowerCase();
            if (!s) return '';
            if (s.includes('audio/mpeg') || s.includes('audio/mp4') || s.includes('mp4a') ||
                s.includes('audio/ogg') || s.includes('vorbis') || s.includes('audio/wav') ||
                s.includes('audio/webm') || s.includes('video/mp4') || s.includes('avc1') ||
                s.includes('video/webm') || s.includes('vp8')) {
                return 'probably';
            }
            if (s.startsWith('audio/') || s.startsWith('video/')) return 'probably';
            return '';
        });
    }
    if (tLower === 'iframe') {
        el._src = 'about:blank';
        el._srcdoc = '';
        el._loading = 'eager';
        el._contentWindow = null;
        el._contentDocument = null;
    }
    return el;
}

const fakeInput1 = Object.assign(makeFakeElement('input'), { id: 'documento', name: 'username', type: 'text', _w: 320, _h: 44 });
fakeInput1.setAttribute('id', 'documento'); fakeInput1.setAttribute('name', 'username'); fakeInput1.setAttribute('type', 'text');
const fakeInput2 = Object.assign(makeFakeElement('input'), { id: 'inputpassword', name: 'password', type: 'password', _w: 320, _h: 44 });
fakeInput2.setAttribute('id', 'inputpassword'); fakeInput2.setAttribute('name', 'password'); fakeInput2.setAttribute('type', 'password');
const fakeSubmit = Object.assign(makeFakeElement('button'), { id: 'submitBtn', name: 'submit', type: 'submit', _w: 160, _h: 44 });
fakeSubmit.setAttribute('id', 'submitBtn'); fakeSubmit.setAttribute('name', 'submit'); fakeSubmit.setAttribute('type', 'submit');
const fakeSpan = makeFakeElement('span');
const bodyEl = Object.assign(makeFakeElement('body'), { _w: 1920, _h: 945 });
const htmlEl = Object.assign(makeFakeElement('html'), { lang: 'es', _w: 1920, _h: 945 });
const headEl = makeFakeElement('head');
let activeEl = bodyEl;

const wins = {};
for (const p of Object.getOwnPropertyNames(globalThis)) {
    if (p === 'SharedArrayBuffer') continue;
    try { wins[p] = globalThis[p]; } catch (e) {}
}

Object.assign(MockDocument.prototype, {
    appendChild: makeNativeFn('appendChild', (c) => c),
    querySelector: makeNativeFn('querySelector', (sel) => {
        if (sel && sel.includes('password')) return fakeInput2;
        if (sel && sel.includes('submit')) return fakeSubmit;
        return fakeInput1;
    }),
    querySelectorAll: makeNativeFn('querySelectorAll', (s) => (s && s.includes('input') ? [fakeInput1, fakeInput2] : [fakeSpan])),
    getElementsByTagName: makeNativeFn('getElementsByTagName', (t) => {
        if (t === 'script') return [{ src: initData.telemetry_path || parsedUrl.pathname, getAttribute: () => null }];
        if (t === 'input') return [fakeInput1, fakeInput2];
        if (t === 'head') return [headEl];
        if (t === 'body') return [bodyEl];
        return [makeFakeElement(t)];
    }),
    getElementsByName: makeNativeFn('getElementsByName', (n) => {
        if (n === 'username') return [fakeInput1];
        if (n === 'password') return [fakeInput2];
        return [];
    }),
    getElementById: makeNativeFn('getElementById', (id) => {
        if (id === 'documento' || id === 'username') return fakeInput1;
        if (id === 'inputpassword' || id === 'password') return fakeInput2;
        if (id === 'submitBtn') return fakeSubmit;
        return null;
    }),
    getElementsByClassName: makeNativeFn('getElementsByClassName', () => [fakeInput1]),
    createElement: makeNativeFn('createElement', (tag) => makeFakeElement(tag)),
    createElementNS: makeNativeFn('createElementNS', (ns, tag) => makeFakeElement(tag)),
    addEventListener: makeNativeFn('addEventListener', registerListener()),
    removeEventListener: makeNativeFn('removeEventListener', removeListener()),
    dispatchEvent: makeNativeFn('dispatchEvent', () => true),
    hasFocus: makeNativeFn('hasFocus', () => true),
    hasPrivateToken: makeNativeFn('hasPrivateToken', async () => false),
});

const documentObj = Object.create(HTMLDocument.prototype);
Object.defineProperties(documentObj, Object.getOwnPropertyDescriptors({
    title: initData.doc_title || 'Área Cliente – Movistar',
    referrer: initData.referrer !== undefined ? initData.referrer : 'https://www.movistar.es/',
    characterSet: 'UTF-8', charset: 'UTF-8', inputEncoding: 'UTF-8', contentType: 'text/html',
    get cookie() { return currentCookieHeader; },
    set cookie(v) {
        if (!v) return;
        const pair = String(v).split(';')[0].trim();
        const eqIdx = pair.indexOf('=');
        if (eqIdx > 0) {
            const name = pair.substring(0, eqIdx).trim();
            const map = {};
            for (const item of currentCookieHeader.split(';')) {
                const p = item.trim();
                const i = p.indexOf('=');
                if (i > 0) map[p.substring(0, i).trim()] = p.substring(i + 1).trim();
            }
            map[name] = pair.substring(eqIdx + 1).trim();
            currentCookieHeader = Object.entries(map).map(([k, val]) => `${k}=${val}`).join('; ');
        }
    },
    domain: parsedUrl.hostname,
    URL: locationObj.href,
    documentURI: locationObj.href,
    location: locationObj,
    compatMode: 'CSS1Compat',
    readyState: 'complete',
    visibilityState: 'visible',
    hidden: false,
    currentScript: { src: initData.telemetry_url },
    documentElement: htmlEl,
    body: bodyEl,
    head: headEl,
    get activeElement() { return activeEl; },
    fonts: {
        status: 'loaded',
        size: 0,
        ready: Promise.resolve(),
        check: () => true,
        load: () => Promise.resolve([]),
        values: () => [][Symbol.iterator](),
        [Symbol.iterator]: () => [][Symbol.iterator](),
    },
}));

Plugin.prototype[Symbol.toStringTag] = 'Plugin';
Plugin.prototype.item = makeNativeFn('item', function (i) { return this[Number(i) >>> 0] || null; });
Plugin.prototype.namedItem = makeNativeFn('namedItem', function (n) { return (n === 'application/pdf' || n === 'text/pdf') ? (this[n] || null) : null; });
MimeType.prototype[Symbol.toStringTag] = 'MimeType';
PluginArray.prototype[Symbol.toStringTag] = 'PluginArray';
PluginArray.prototype.item = makeNativeFn('item', function (i) { return this[Number(i) >>> 0] || null; });
PluginArray.prototype.namedItem = makeNativeFn('namedItem', function (n) { return (typeof n === 'string' && this[n]) ? this[n] : null; });
PluginArray.prototype.refresh = makeNativeFn('refresh', () => {});
MimeTypeArray.prototype[Symbol.toStringTag] = 'MimeTypeArray';
MimeTypeArray.prototype.item = makeNativeFn('item', function (i) { return this[Number(i) >>> 0] || null; });
MimeTypeArray.prototype.namedItem = makeNativeFn('namedItem', function (n) { return (typeof n === 'string' && this[n]) ? this[n] : null; });

// Build authentic iterable PluginArray + MimeTypeArray matching Windows Chrome PDF Viewer
function buildPluginsAndMimes() {
    const mimePdf = Object.assign(Object.create(MimeType.prototype), { type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format', enabledPlugin: null });
    const mimeTextPdf = Object.assign(Object.create(MimeType.prototype), { type: 'text/pdf', suffixes: 'pdf', description: 'Portable Document Format', enabledPlugin: null });
    const pluginSpecs = [
        ['PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
        ['Chrome PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
        ['Chromium PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
        ['Microsoft Edge PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
        ['WebKit built-in PDF', 'Portable Document Format', 'internal-pdf-viewer'],
    ];
    const pluginsList = pluginSpecs.map(([name, description, filename]) => {
        const m0 = Object.assign(Object.create(MimeType.prototype), { type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format', enabledPlugin: null });
        const m1 = Object.assign(Object.create(MimeType.prototype), { type: 'text/pdf', suffixes: 'pdf', description: 'Portable Document Format', enabledPlugin: null });
        const p = Object.create(Plugin.prototype);
        p[0] = m0;
        p[1] = m1;
        p.length = 2;
        p.name = name;
        p.description = description;
        p.filename = filename;
        p[Symbol.iterator] = function* () { yield m0; yield m1; };
        Object.defineProperty(p, 'application/pdf', { value: m0, enumerable: false, configurable: true });
        Object.defineProperty(p, 'text/pdf', { value: m1, enumerable: false, configurable: true });
        m0.enabledPlugin = p;
        m1.enabledPlugin = p;
        return p;
    });
    const pluginsArr = Object.create(PluginArray.prototype);
    pluginsArr.length = pluginsList.length;
    pluginsArr[Symbol.iterator] = function* () { yield* pluginsList; };
    pluginsList.forEach((p, idx) => {
        pluginsArr[idx] = p;
        Object.defineProperty(pluginsArr, p.name, { value: p, enumerable: false, configurable: true });
    });

    mimePdf.enabledPlugin = pluginsList[0];
    mimeTextPdf.enabledPlugin = pluginsList[0];
    const mimesArr = Object.create(MimeTypeArray.prototype);
    mimesArr[0] = mimePdf;
    mimesArr[1] = mimeTextPdf;
    mimesArr.length = 2;
    mimesArr[Symbol.iterator] = function* () { yield mimePdf; yield mimeTextPdf; };
    Object.defineProperty(mimesArr, 'application/pdf', { value: mimePdf, enumerable: false, configurable: true });
    Object.defineProperty(mimesArr, 'text/pdf', { value: mimeTextPdf, enumerable: false, configurable: true });
    return { plugins: pluginsArr, mimeTypes: mimesArr };
}
const { plugins: pluginsObj, mimeTypes: mimeTypesObj } = buildPluginsAndMimes();

const uaString = initData.ua || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36';
const chromeVerMatch = uaString.match(/Chrome\/(\d+)\.(\d+\.\d+\.\d+)/);
const chromeMajor = initData.chrome_major || (chromeVerMatch ? chromeVerMatch[1] : '150');
const chromeFullVer = initData.chrome_full || (chromeVerMatch ? `${chromeVerMatch[1]}.${chromeVerMatch[2]}` : '150.0.0.0');
const notBrand = initData.not_brand || 'Not;A=Brand';
const notBrandVer = initData.not_brand_ver || '8';

const brandsArr = [
    { brand: notBrand, version: notBrandVer },
    { brand: 'Chromium', version: chromeMajor },
    { brand: 'Google Chrome', version: chromeMajor },
];
const fullBrandsArr = [
    { brand: notBrand, version: `${notBrandVer}.0.0.0` },
    { brand: 'Chromium', version: chromeFullVer },
    { brand: 'Google Chrome', version: chromeFullVer },
];

const unsupportedPerms = new Set(['speaker', 'device-info', 'bluetooth', 'clipboard', 'accessibility-events']);
const grantedPerms = new Set(['accelerometer', 'gyroscope', 'magnetometer']);

Permissions.prototype.query = makeNativeFn('query', (desc) => {
    const name = desc && desc.name;
    if (name === 'ambient-light-sensor') {
        return Promise.reject(new TypeError("Failed to execute 'query' on 'Permissions': GenericSensorExtraClasses flag is not enabled."));
    }
    if (unsupportedPerms.has(name)) {
        return Promise.reject(new TypeError(`Failed to execute 'query' on 'Permissions': Failed to read the 'name' property from 'PermissionDescriptor': The provided value '${name}' is not a valid enum value of type PermissionName.`));
    }
    if (grantedPerms.has(name)) {
        return Promise.resolve({ state: 'granted', onchange: null });
    }
    return Promise.resolve({ state: 'prompt', onchange: null });
});
const permissionsObj = Object.create(Permissions.prototype);

MediaDevices.prototype.enumerateDevices = makeNativeFn('enumerateDevices', async () => []);
const mediaDevicesObj = Object.create(MediaDevices.prototype);

StorageManager.prototype.estimate = makeNativeFn('estimate', async () => ({ quota: 10737418240, usage: 0 }));
const storageObj = Object.create(StorageManager.prototype);

NavigatorUAData.prototype.getHighEntropyValues = makeNativeFn('getHighEntropyValues', async (hints) => {
    const out = { brands: brandsArr, mobile: false, platform: 'Windows' };
    const all = {
        architecture: 'x86', bitness: '64', model: '',
        platformVersion: '15.0.0', uaFullVersion: chromeFullVer,
        fullVersionList: fullBrandsArr, wow64: false
    };
    for (const h of (hints || Object.keys(all))) {
        if (h in all) out[h] = all[h];
    }
    return out;
});
NavigatorUAData.prototype.toJSON = makeNativeFn('toJSON', () => ({ brands: brandsArr, mobile: false, platform: 'Windows' }));
const userAgentDataObj = Object.create(NavigatorUAData.prototype);
Object.assign(userAgentDataObj, { brands: brandsArr, mobile: false, platform: 'Windows' });

SpeechSynthesis.prototype.getVoices = makeNativeFn('getVoices', () => [{
    name: 'Microsoft Helena - Spanish (Spain)',
    lang: 'es-ES',
    voiceURI: 'Microsoft Helena - Spanish (Spain)',
    localService: true,
    default: true
}]);
const speechSynthesisObj = Object.create(SpeechSynthesis.prototype);

function Navigator() {}
_nativeFnStrings.set(Navigator, 'function Navigator() { [native code] }');
const navigatorProto = Navigator.prototype;
const navigatorPropsSpec = {
    vendorSub: '',
    productSub: '20030107',
    vendor: 'Google Inc.',
    maxTouchPoints: 0,
    scheduling: { isInputPending: makeNativeFn('isInputPending', () => false) },
    userActivation: { hasBeenActive: true, isActive: true },
    geolocation: { getCurrentPosition: makeNativeFn('getCurrentPosition', () => {}), watchPosition: makeNativeFn('watchPosition', () => 0), clearWatch: makeNativeFn('clearWatch', () => {}) },
    doNotTrack: null,
    webkitTemporaryStorage: { queryUsageAndQuota: makeNativeFn('queryUsageAndQuota', (cb) => cb && cb(0, 2147483648)) },
    webkitPersistentStorage: { queryUsageAndQuota: makeNativeFn('queryUsageAndQuota', (cb) => cb && cb(0, 0)) },
    windowControlsOverlay: { visible: false, getTitlebarAreaRect: makeNativeFn('getTitlebarAreaRect', () => ({ x: 0, y: 0, width: 0, height: 0 })) },
    hardwareConcurrency: 8,
    cookieEnabled: true,
    appCodeName: 'Mozilla',
    appName: 'Netscape',
    appVersion: uaString.replace(/^Mozilla\//, ''),
    platform: 'Win32',
    product: 'Gecko',
    userAgent: uaString,
    language: (initData.langs && initData.langs[0]) || 'es-ES',
    languages: initData.langs || ['es-ES', 'es', 'en'],
    onLine: true,
    webdriver: false,
    plugins: pluginsObj,
    mimeTypes: mimeTypesObj,
    pdfViewerEnabled: true,
    connection: { effectiveType: '4g', rtt: 100, downlink: 10, saveData: false, type: null, onchange: null },
    getGamepads: () => [null, null, null, null],
    javaEnabled: () => false,
    sendBeacon: function (u, d) { try { __bridgeSend('POST', u, d, { 'Content-Type': 'text/plain;charset=UTF-8' }); } catch (e) {} return true; },
    vibrate: () => true,
    cpuPerformance: undefined,
    deprecatedRunAdAuctionEnforcesKAnonymity: true,
    protectedAudience: { queryFeatureSupport: () => false },
    bluetooth: { getAvailability: async () => false },
    clipboard: {},
    credentials: {},
    keyboard: {},
    managed: {},
    mediaDevices: mediaDevicesObj,
    serviceWorker: {},
    virtualKeyboard: {},
    wakeLock: {},
    deviceMemory: 8,
    userAgentData: userAgentDataObj,
    locks: {},
    storage: storageObj,
    gpu: {},
    login: {},
    ink: {},
    mediaCapabilities: {},
    permissions: permissionsObj,
    devicePosture: { type: 'continuous' },
    hid: {},
    mediaSession: { metadata: null, playbackState: 'none' },
    presentation: {},
    serial: {},
    usb: {},
    xr: { isSessionSupported: async () => false },
    storageBuckets: {},
    adAuctionComponents: () => [],
    runAdAuction: async () => null,
    canLoadAdAuctionFencedFrame: () => false,
    canShare: () => false,
    share: async () => {},
    clearAppBadge: async () => {},
    getBattery: async () => ({ charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1 }),
    getUserMedia: () => {},
    requestMIDIAccess: async () => ({}),
    requestMediaKeySystemAccess: async () => { throw new Error('NotSupportedError'); },
    setAppBadge: async () => {},
    webkitGetUserMedia: () => {},
    clearOriginJoinedAdInterestGroups: async () => {},
    createAuctionNonce: async () => '',
    joinAdInterestGroup: async () => {},
    leaveAdInterestGroup: async () => {},
    updateAdInterestGroups: () => {},
    deprecatedReplaceInURN: async () => {},
    deprecatedURNToURL: async () => '',
    getInstalledRelatedApps: async () => [],
    getInterestGroupAdAuctionData: async () => ({}),
    registerProtocolHandler: () => {},
    unregisterProtocolHandler: () => {},
};

if (isFirefox) {
    // Firefox ships a much smaller navigator surface. Leaving the Chromium-only
    // members in place makes the sensor self-contradictory: the UA says Firefox
    // while navigator exposes userAgentData / deviceMemory / window.chrome that
    // only Chromium has. Akamai answers 201 and then never validates.
    navigatorPropsSpec.vendor = '';
    navigatorPropsSpec.oscpu = 'Windows NT 10.0; Win64; x64';
    navigatorPropsSpec.buildID = '20181001000000';
    const chromeOnly = [
        'userAgentData', 'scheduling', 'userActivation', 'webkitTemporaryStorage',
        'webkitPersistentStorage', 'windowControlsOverlay', 'deviceMemory', 'connection',
        'cpuPerformance', 'deprecatedRunAdAuctionEnforcesKAnonymity', 'protectedAudience',
        'managed', 'virtualKeyboard', 'ink', 'hid', 'devicePosture', 'keyboard',
        'storageBuckets', 'adAuctionComponents', 'runAdAuction', 'canLoadAdAuctionFencedFrame',
        'clearAppBadge', 'setAppBadge', 'webkitGetUserMedia',
        'clearOriginJoinedAdInterestGroups', 'createAuctionNonce', 'joinAdInterestGroup',
        'leaveAdInterestGroup', 'updateAdInterestGroups', 'deprecatedReplaceInURN',
        'deprecatedURNToURL', 'getInstalledRelatedApps', 'getInterestGroupAdAuctionData',
        'presentation', 'serial', 'usb', 'login', 'bluetooth',
    ];
    for (const k of chromeOnly) delete navigatorPropsSpec[k];
}

for (const [k, val] of Object.entries(navigatorPropsSpec)) {
    if (typeof val === 'function') {
        Object.defineProperty(navigatorProto, k, {
            value: makeNativeFn(k, val),
            enumerable: true,
            configurable: true,
            writable: true,
        });
    } else {
        defineNativeGetter(navigatorProto, k, () => val);
    }
}
const navigatorObj = Object.create(navigatorProto);

const screenPropsSpec = {
    width: 1920, height: 1080, availWidth: 1920, availHeight: 1040,
    colorDepth: 24, pixelDepth: 24, availLeft: 0, availTop: 0,
    orientation: { angle: 0, type: 'landscape-primary', onchange: null },
};
for (const [k, val] of Object.entries(screenPropsSpec)) {
    defineNativeGetter(Screen.prototype, k, () => val);
}
const screenObj = Object.create(Screen.prototype);

function XPathResult() {}
XPathResult.ANY_TYPE = 0;
XPathResult.NUMBER_TYPE = 1;
XPathResult.STRING_TYPE = 2;
XPathResult.BOOLEAN_TYPE = 3;

// Deterministic compressed triangle wave AudioBuffer generator (non-zero across full range)
function generateRealisticAudioSamples(length, sampleRate) {
    const out = new Float32Array(length);
    const freq = 10000;
    for (let i = 0; i < length; i++) {
        const t = i / sampleRate;
        const phase = (t * freq) % 1;
        const tri = 1 - 4 * Math.abs(Math.round(phase - 0.25) - (phase - 0.25));
        // Apply subtle knee soft-clip compression similar to Chrome Biquad/DynamicsCompressor
        const env = i < 44 ? (i / 44) : 1.0;
        const shaped = Math.tanh(tri * 1.15 * env) * 0.42;
        out[i] = shaped;
    }
    return out;
}

class LiveBridgeXHR {
    constructor() {
        this.readyState = 0;
        this.status = 0;
        this.responseText = '';
        this.headers = {};
        this._listeners = {};
    }
    open(method, url) {
        this.method = method;
        this.url = url;
        this.readyState = 1;
    }
    setRequestHeader(k, v) { this.headers[k] = v; }
    addEventListener(ev, fn) {
        if (!this._listeners[ev]) this._listeners[ev] = [];
        this._listeners[ev].push(fn);
    }
    send(body) {
        const id = ++xhrCounter;
        // Akamai also probes chrome-extension:// moz-extension:// data: and blob:
        // URLs over plain XHR to fingerprint installed addons. Those can never
        // succeed in a clean browser, so fail them locally instead of paying a
        // Python round-trip and a proxy request for each one.
        const u = String(this.url || '');
        const routable = u === '' || u.charAt(0) === '/'
            || u.indexOf('http://') === 0 || u.indexOf('https://') === 0;
        if (!routable) {
            this.readyState = 4;
            this.status = 0;
            this.responseText = '';
            const self = this;
            setTimeout(function () {
                try { if (self.onreadystatechange) self.onreadystatechange(); } catch (e) {}
                try { if (self.onload) self.onload(); } catch (e) {}
                try { if (self.onerror) self.onerror(); } catch (e) {}
                for (const fn of (self._listeners['load'] || [])) { try { fn(); } catch (e) {} }
                for (const fn of (self._listeners['loadend'] || [])) { try { fn(); } catch (e) {} }
                for (const fn of (self._listeners['error'] || [])) { try { fn(); } catch (e) {} }
            }, 0);
            return;
        }
        pendingXhrs[id] = this;
        process.stdout.write(JSON.stringify({
            type: 'xhr_request',
            id,
            t: Date.now() - global.__pageStartTs,
            method: this.method || 'POST',
            url: this.url,
            headers: this.headers,
            body
        }) + '\n');
    }
}

let pendingXhrs = {};
let xhrCounter = 0;

// Newer Akamai builds sometimes post telemetry through fetch() or
// navigator.sendBeacon() instead of XMLHttpRequest. Route both through the
// same bridge so the sensor is never silently swallowed.
function __bridgeSend(method, url, body, headers) {
    const id = ++xhrCounter;
    const xhr = new LiveBridgeXHR();
    xhr.method = method; xhr.url = url;

    // Akamai probes a long list of chrome-extension:// moz-extension:// data: and
    // blob: URLs purely to fingerprint installed addons. They can never succeed
    // in a clean browser, so answer them locally as an instant failure instead of
    // paying a Python round-trip (and a proxy hit) for each one.
    const u = String(url || '');
    const routable = u === '' || u.charAt(0) === '/'
        || u.indexOf('http://') === 0 || u.indexOf('https://') === 0;
    if (!routable) {
        xhr.readyState = 4;
        xhr.status = 0;
        xhr.responseText = '';
        return { xhr, id };
    }

    pendingXhrs[id] = xhr;
    let h = {};
    try { if (headers) { for (const k in headers) h[k] = String(headers[k]); } } catch (e) {}
    try {
        process.stdout.write(JSON.stringify({
            type: 'xhr_request', id, t: Date.now() - global.__pageStartTs,
            method, url, headers: h,
            body: (body == null) ? '' : String(body)
        }) + '\n');
    } catch (e) {}
    return { xhr, id };
}

function __bridgeFetch(input, init) {
    let url = (typeof input === 'string') ? input : ((input && input.url) || '');
    let method = 'POST', body = '', headers = {};
    try {
        if (init) {
            if (init.method) method = String(init.method).toUpperCase();
            if (init.body != null) body = init.body;
            if (init.headers) {
                if (typeof init.headers.forEach === 'function') init.headers.forEach((v, k) => { headers[k] = v; });
                else headers = Object.assign({}, init.headers);
            }
        }
    } catch (e) {}
    try {
        if (input && typeof input === 'object' && typeof input.text === 'function' && !init) body = input;
    } catch (e) {}
    const rec = __bridgeSend(method, url, body, headers);
    return new Promise((resolve) => {
        const chk = setInterval(() => {
            if (rec.xhr.readyState === 4) {
                clearInterval(chk);
                resolve({
                    ok: true, status: rec.xhr.status || 201, statusText: 'OK',
                    url, type: 'basic', redirected: false,
                    headers: { get: () => 'application/json', forEach: () => {} },
                    text: () => Promise.resolve(rec.xhr.responseText || ''),
                    json: () => { try { return Promise.resolve(JSON.parse(rec.xhr.responseText || '{}')); }
                                 catch (e) { return Promise.resolve({}); } },
                    arrayBuffer: () => Promise.resolve(new ArrayBuffer(0)),
                    blob: () => Promise.resolve({}), clone: function () { return this; }
                });
            }
        }, 5);
        setTimeout(() => { clearInterval(chk); resolve({ ok: true, status: 201, text: () => Promise.resolve(''),
            json: () => Promise.resolve({}), headers: { get: () => '', forEach: () => {} }, clone: function () { return this; } }); }, 8000);
    });
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
    try {
        const msg = JSON.parse(line);
        if (msg.type === 'xhr_response') {
            if (msg.cookie_str) currentCookieHeader = msg.cookie_str;
            const xhr = pendingXhrs[msg.id];
            delete pendingXhrs[msg.id];
            if (xhr) {
                xhr.readyState = 4;
                xhr.status = msg.status || 201;
                xhr.responseText = msg.body || '{"success":true}';
                if (xhr.onreadystatechange) try { xhr.onreadystatechange(); } catch (e) {}
                if (xhr.onload) try { xhr.onload(); } catch (e) {}
                for (const fn of (xhr._listeners['load'] || [])) try { fn(); } catch (e) {}
                for (const fn of (xhr._listeners['loadend'] || [])) try { fn(); } catch (e) {}
            }
            if (msg.done) process.exit(0);
        } else if (msg.type === 'interact') {
            scheduleHumanInteractions(msg.delay || 0);
        } else if (msg.type === 'submit') {
            fireDocumentLifecycle();
            triggerAkamaiApi();
        } else if (msg.type === 'exit') {
            rl.close();
            process.exit(0);
        }
    } catch (e) {}
});
rl.on('close', () => process.exit(0));

function AudioNode() {}
class AnalyserNode extends AudioNode {}
class OscillatorNode extends AudioNode {}
class DynamicsCompressorNode extends AudioNode {}
class BiquadFilterNode extends AudioNode {}
class GainNode extends AudioNode {}

const audioConnect = (dest) => dest || {};

class BaseAudioContext extends EventTarget {
    decodeAudioData(buf) {
        if (!buf || buf.byteLength < 44) {
            return Promise.reject(new TypeError('Failed to execute decodeAudioData: Unable to decode audio data'));
        }
        return Promise.resolve(this.createBuffer(1, 1024, this.sampleRate || 44100));
    }
    createOscillator() {
        return { connect: audioConnect, disconnect: () => {}, start: () => {}, stop: () => {}, numberOfInputs: 0, numberOfOutputs: 1, frequency: { value: 440, setValueAtTime: () => {} }, detune: { value: 0 }, type: 'triangle' };
    }
    createDynamicsCompressor() {
        return {
            connect: audioConnect, disconnect: () => {}, reduction: -20.5, numberOfInputs: 1, numberOfOutputs: 1,
            channelCount: 2, channelCountMode: 'clamped-max', channelInterpretation: 'speakers',
            threshold: { value: -50, setValueAtTime: () => {} }, knee: { value: 40, setValueAtTime: () => {} },
            ratio: { value: 12, setValueAtTime: () => {} }, attack: { value: 0, setValueAtTime: () => {} },
            release: { value: 0.25, setValueAtTime: () => {} }
        };
    }
    createAnalyser() {
        let _fft = 2048;
        return {
            connect: audioConnect, disconnect: () => {},
            get fftSize() { return _fft; },
            set fftSize(v) { _fft = Number(v) || 2048; },
            get frequencyBinCount() { return Math.floor(_fft / 2); },
            numberOfInputs: 1, numberOfOutputs: 0,
            minDecibels: -100, maxDecibels: -30, smoothingTimeConstant: 0.8,
            getFloatFrequencyData: (a) => {
                if (!a) return;
                for (let i = 0; i < a.length; i++) a[i] = -38.5 - ((i * 7) % 53) * 0.65;
            },
            getByteFrequencyData: (a) => {
                if (!a) return;
                for (let i = 0; i < a.length; i++) a[i] = 64 + ((i * 11) % 120);
            },
            getFloatTimeDomainData: (a) => a && a.fill(0),
            getByteTimeDomainData: (a) => a && a.fill(128)
        };
    }
    createBiquadFilter() {
        return { connect: audioConnect, disconnect: () => {}, numberOfInputs: 1, numberOfOutputs: 1, type: 'lowpass', frequency: { value: 350, setValueAtTime: () => {} }, Q: { value: 1, setValueAtTime: () => {} }, gain: { value: 0, setValueAtTime: () => {} } };
    }
    createDelay() { return { connect: audioConnect, disconnect: () => {}, numberOfInputs: 1, numberOfOutputs: 1, delayTime: { value: 0, setValueAtTime: () => {} } }; }
    createGain() { return { connect: audioConnect, disconnect: () => {}, numberOfInputs: 1, numberOfOutputs: 1, gain: { value: 1, setValueAtTime: () => {} } }; }
    createBuffer(ch = 1, len = 1, sr = 44100) {
        const chData = Array.from({ length: Math.max(1, ch) }, () => new Float32Array(len));
        return { numberOfChannels: ch, length: len, sampleRate: sr, getChannelData: (c = 0) => chData[c] || chData[0] };
    }
    createBufferSource() { return { connect: audioConnect, disconnect: () => {}, start: () => {}, stop: () => {}, buffer: null, numberOfInputs: 0, numberOfOutputs: 1 }; }
    createScriptProcessor() { return { connect: audioConnect, disconnect: () => {}, addEventListener: () => {} }; }
}

function CSSStyleDeclaration() {}
function PublicKeyCredential() {}
function AuthenticatorResponse() {}
function AuthenticatorAttestationResponse() {}
function AuthenticatorAssertionResponse() {}
function MediaMetadata() {}
function Notification() {}
Notification.permission = 'default';
Notification.maxActions = 2;
Notification.requestPermission = async () => 'default';

const _nodeVm = require('vm');
const { resolveObjectURL: _resolveObjectURL } = require('buffer');
const _blobUrlCache = new Map();
const _origCreateObjectURL = URL.createObjectURL.bind(URL);
const _origRevokeObjectURL = URL.revokeObjectURL.bind(URL);
URL.createObjectURL = makeNativeFn('createObjectURL', (obj) => {
    const u = _origCreateObjectURL(obj);
    if (obj && typeof obj.text === 'function') _blobUrlCache.set(u, obj);
    return u;
});
URL.revokeObjectURL = makeNativeFn('revokeObjectURL', (u) => {
    setTimeout(() => _blobUrlCache.delete(String(u || '')), 500);
    try { return _origRevokeObjectURL(u); } catch (e) {}
});

function SharedWorker(scriptUrl) {
    const port1Listeners = { message: [], messageerror: [] };
    const queuedMsgs = [];
    let _started = false;
    let _onmessage = null;

    const deliver = (data) => {
        if (!_started && typeof _onmessage !== 'function' && port1Listeners.message.length === 0) {
            queuedMsgs.push(data);
            return;
        }
        const ev = { type: 'message', data };
        if (typeof _onmessage === 'function') {
            try { _onmessage.call(port1, ev); } catch (e) {}
        }
        for (const fn of port1Listeners.message) {
            try { fn.call(port1, ev); } catch (e) {}
        }
    };
    const flushQueue = () => {
        while (queuedMsgs.length > 0 && (_started || typeof _onmessage === 'function' || port1Listeners.message.length > 0)) {
            deliver(queuedMsgs.shift());
        }
    };

    const port1 = {
        start: () => { _started = true; flushQueue(); },
        postMessage: () => {},
        close: () => {},
        addEventListener: (ev, fn) => {
            if (typeof fn === 'function') {
                (port1Listeners[ev] = port1Listeners[ev] || []).push(fn);
                if (ev === 'message') flushQueue();
            }
        },
        removeEventListener: (ev, fn) => {
            if (port1Listeners[ev]) port1Listeners[ev] = port1Listeners[ev].filter((f) => f !== fn);
        },
        get onmessage() { return _onmessage; },
        set onmessage(fn) { _onmessage = fn; if (typeof fn === 'function') flushQueue(); },
        onmessageerror: null,
    };

    const instance = {
        port: port1,
        onerror: null,
        addEventListener: () => {},
        removeEventListener: () => {},
    };

    try {
        const key = String(scriptUrl || '');
        const blob = _blobUrlCache.get(key) || _resolveObjectURL(key);
        if (blob && typeof blob.text === 'function') {
            blob.text().then((code) => {
                setTimeout(() => {
                    try {
                        const workerSelf = {
                            onconnect: null,
                            close: () => {},
                            navigator: navigatorObj,
                            OffscreenCanvas,
                            performance: wins.performance,
                            Intl,
                            Date,
                            Promise,
                            fetch: __bridgeFetch,
                            console,
                            setTimeout,
                            clearTimeout,
                        };
                        workerSelf.self = workerSelf;
                        _nodeVm.runInNewContext(code, workerSelf);
                        if (typeof workerSelf.onconnect === 'function') {
                            workerSelf.onconnect({
                                ports: [{ postMessage: (msg) => setTimeout(() => deliver(msg), 2), start: () => {}, close: () => {} }]
                            });
                        }
                    } catch (e) {
                        if (typeof instance.onerror === 'function') try { instance.onerror(e); } catch (_) {}
                    }
                }, 8);
            }).catch(() => {});
        }
    } catch (e) {}

    return instance;
}
_nativeFnStrings.set(SharedWorker, 'function SharedWorker() { [native code] }');
class OffscreenCanvas {
    constructor(width = 300, height = 150) {
        this.width = width;
        this.height = height;
        this._drawSeed = `offscreen:${width}x${height}`;
    }
    getContext(type) {
        if (type === '2d') return makeCanvas2D(this);
        if (type === 'webgl2') return makeWebGLContext(this, true);
        if (type === 'webgl' || type === 'experimental-webgl') return makeWebGLContext(this, false);
        return null;
    }
}

class MockAudioContext extends BaseAudioContext {
    constructor() {
        super();
        this.sampleRate = 44100;
        this.state = 'running';
        this.baseLatency = 0.0058;
        this.outputLatency = 0.01;
        this.destination = {
            channelCount: 2, channelCountMode: 'explicit', channelInterpretation: 'speakers',
            maxChannelCount: 2, numberOfInputs: 1, numberOfOutputs: 0,
            connect: audioConnect, disconnect: () => {},
        };
    }
    close() { this.state = 'closed'; return Promise.resolve(); }
    resume() { return Promise.resolve(); }
    suspend() { this.state = 'suspended'; return Promise.resolve(); }
}

class MockOfflineAudioContext extends BaseAudioContext {
    constructor(channels = 1, length = 44100, sampleRate = 44100) {
        super();
        this.length = length;
        this.sampleRate = sampleRate;
        this.state = 'suspended';
        this._channels = channels;
        this._completeListeners = [];
        this.oncomplete = null;
        this.destination = {
            channelCount: channels || 1,
            channelCountMode: 'explicit',
            channelInterpretation: 'discrete',
            maxChannelCount: channels || 1,
            numberOfInputs: 1,
            numberOfOutputs: 0,
            connect: audioConnect,
            disconnect: () => {},
        };
    }
    addEventListener(ev, fn) { if (ev === 'complete' && typeof fn === 'function') this._completeListeners.push(fn); }
    removeEventListener(ev, fn) { if (ev === 'complete') this._completeListeners = this._completeListeners.filter((x) => x !== fn); }
    createDynamicsCompressor() {
        return {
            connect: audioConnect, disconnect: () => {}, reduction: -90, numberOfInputs: 1, numberOfOutputs: 1,
            channelCount: 2, channelCountMode: 'explicit', channelInterpretation: 'discrete',
            threshold: { value: -50, setValueAtTime: () => {} }, knee: { value: 40, setValueAtTime: () => {} },
            ratio: { value: 12, setValueAtTime: () => {} }, attack: { value: 0, setValueAtTime: () => {} },
            release: { value: 0.25, setValueAtTime: () => {} }
        };
    }
    startRendering() {
        const samples = generateRealisticAudioSamples(this.length, this.sampleRate);
        const renderedBuffer = {
            length: this.length,
            sampleRate: this.sampleRate,
            numberOfChannels: this._channels,
            getChannelData: () => samples
        };
        return new Promise((resolve) => {
            setTimeout(() => {
                this.state = 'closed';
                const evt = { renderedBuffer };
                if (typeof this.oncomplete === 'function') try { this.oncomplete(evt); } catch (e) {}
                for (const fn of this._completeListeners) try { fn(evt); } catch (e) {}
                resolve(renderedBuffer);
            }, 5);
        });
    }
}

tagProtoMethodsNative(BaseAudioContext.prototype);
tagProtoMethodsNative(MockAudioContext.prototype);
tagProtoMethodsNative(MockOfflineAudioContext.prototype);
_nativeFnStrings.set(BaseAudioContext, 'function BaseAudioContext() { [native code] }');
_nativeFnStrings.set(MockAudioContext, 'function AudioContext() { [native code] }');
_nativeFnStrings.set(MockOfflineAudioContext, 'function OfflineAudioContext() { [native code] }');

try { Object.setPrototypeOf(locationObj, Location.prototype); } catch (e) {}

const CSS = {
    supports: makeNativeFn('supports', (a, b) => {
        const s = b === undefined ? String(a || '') : `${a}:${b}`;
        const low = s.toLowerCase();
        if (low.includes('-moz-') || low.includes('-ms-') || low.includes('-o-') || low.includes('apple-')) return false;
        if (low.includes('nonexistent') || low.includes('invalid')) return false;
        return true;
    }),
    escape: makeNativeFn('escape', (s) => String(s || '').replace(/[^a-zA-Z0-9_-]/g, '\\$&')),
};

function createWebStorage() {
    const store = Object.create(null);
    const s = Object.create(Storage.prototype);
    Object.defineProperties(s, {
        getItem: { value: makeNativeFn('getItem', (k) => (Object.prototype.hasOwnProperty.call(store, String(k)) ? store[String(k)] : null)) },
        setItem: { value: makeNativeFn('setItem', (k, v) => { store[String(k)] = String(v); }) },
        removeItem: { value: makeNativeFn('removeItem', (k) => { delete store[String(k)]; }) },
        clear: { value: makeNativeFn('clear', () => { for (const k of Object.keys(store)) delete store[k]; }) },
        key: { value: makeNativeFn('key', (idx) => { const ks = Object.keys(store); return idx >= 0 && idx < ks.length ? ks[idx] : null; }) },
        length: { get: () => Object.keys(store).length },
    });
    return s;
}

Object.assign(wins, {
    CSS,
    Window, EventTarget, Node, Element,
    HTMLElement: MockHTMLElement,
    Document: MockDocument,
    HTMLDocument,
    Location, History, Screen, Storage,
    PluginArray, Plugin, MimeTypeArray, MimeType,
    Permissions, PermissionStatus, SpeechSynthesis, MediaDevices, NavigatorUAData, StorageManager, FileReader,
    AudioNode, AnalyserNode, OscillatorNode, DynamicsCompressorNode, BiquadFilterNode, GainNode, BaseAudioContext,
    Navigator,
    navigator: navigatorObj,
    screen: screenObj,
    innerWidth: 1920, innerHeight: 945, outerWidth: 1920, outerHeight: 1040,
    devicePixelRatio: 1, screenX: 0, screenY: 0, screenLeft: 0, screenTop: 0,
    performance: {
        now: makeNativeFn('now', () => Date.now() - global.__pageStartTs),
        timeOrigin: global.__pageStartTs,
        timing: { navigationStart: global.__pageStartTs },
        getEntriesByType: makeNativeFn('getEntriesByType', () => []),
        memory: { jsHeapSizeLimit: 4294705152, totalJSHeapSize: 12451840, usedJSHeapSize: 9123456 }
    },
    document: documentObj,
    HTMLCanvasElement, CanvasRenderingContext2D, HTMLIFrameElement, CSSStyleDeclaration,
    PublicKeyCredential, AuthenticatorResponse, AuthenticatorAttestationResponse, AuthenticatorAssertionResponse,
    MediaMetadata, SharedWorker, OffscreenCanvas, Blob: global.Blob, URL: global.URL,
    cookieStore: { get: async () => null, getAll: async () => [] },
    crossOriginIsolated: false,
    location: locationObj,
    addEventListener: registerListener(), removeEventListener: removeListener(), dispatchEvent: () => true,
    localStorage: createWebStorage(),
    sessionStorage: createWebStorage(),
    history: { length: 2, pushState: () => {}, replaceState: () => {} },
    requestAnimationFrame: makeNativeFn('requestAnimationFrame', (cb) => setTimeout(cb, 16)),
    cancelAnimationFrame: makeNativeFn('cancelAnimationFrame', (id) => clearTimeout(id)),
    clearTimeout, setTimeout, setInterval, clearInterval,
    WebGLRenderingContext,
    WebGL2RenderingContext,
    XPathResult,
    AudioContext: MockAudioContext,
    webkitAudioContext: MockAudioContext,
    OfflineAudioContext: MockOfflineAudioContext,
    webkitOfflineAudioContext: MockOfflineAudioContext,
    crypto: crypto.webcrypto,
    chrome: {
        loadTimes: makeNativeFn('loadTimes', () => ({})),
        csi: makeNativeFn('csi', () => ({ onloadT: global.__pageStartTs + 240, startE: global.__pageStartTs, pageT: 390, tran: 15 })),
        app: { isInstalled: false, InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' } }
    },
    matchMedia: makeNativeFn('matchMedia', (q) => ({ matches: false, media: String(q || ''), onchange: null, addListener: () => {}, removeListener: () => {}, addEventListener: () => {}, removeEventListener: () => {} })),
    getComputedStyle: makeNativeFn('getComputedStyle', (el) => {
        const st = (el && el.style) || {};
        const resolveColor = (c) => {
            const low = String(c || '').trim().toLowerCase();
            if (low === 'accentcolor') return 'rgb(0, 117, 255)';
            if (low === 'buttontext' || low === 'canvastext' || low === 'activetext') return 'rgb(16, 16, 16)';
            if (low === 'canvas' || low === 'field') return 'rgb(255, 255, 255)';
            if (low === 'visitedtext') return 'rgb(85, 26, 139)';
            return c || 'rgb(16, 16, 16)';
        };
        const col = resolveColor(st.color);
        const outlineCol = resolveColor(st.outlineColor || 'buttontext');
        const bg = st.backgroundColor || 'rgba(0, 0, 0, 0)';
        const ff = st.fontFamily || '"Times New Roman"';
        const fs = st.fontSize || '16px';
        return {
            color: col,
            outlineColor: outlineCol,
            borderColor: col,
            caretColor: col,
            backgroundColor: bg,
            accentColor: st.accentColor || 'auto',
            fontFamily: ff,
            fontSize: fs,
            zIndex: st.zIndex || 'auto',
            display: st.display || 'block',
            visibility: st.visibility || 'visible',
            getPropertyValue: (p) => {
                if (p === 'color') return col;
                if (p === 'outline-color') return outlineCol;
                if (p === 'background-color') return bg;
                if (p === 'accent-color') return st.accentColor || 'auto';
                if (p === 'font-family') return ff;
                if (p === 'font-size') return fs;
                if (p === 'z-index') return st.zIndex || 'auto';
                return '';
            }
        };
    }),
    XMLHttpRequest: LiveBridgeXHR,
    DeviceOrientationEvent: function () {},
    DeviceMotionEvent: function () {},
    TouchEvent: function () {},
    PointerEvent: function () {},
    RTCPeerConnection: function () { return { createDataChannel: () => ({}), createOffer: async () => ({}), setLocalDescription: async () => {}, close: () => {} }; },
    indexedDB: { open: () => ({}) },
    speechSynthesis: speechSynthesisObj,
    PushManager: function () {},
    Notification,
});

delete wins.SharedArrayBuffer;
wins.self = wins;
wins.top = wins;
wins.parent = wins;
wins.window = wins;
wins.frames = wins;
for (const k of Object.keys(wins)) {
    try { global[k] = wins[k]; } catch (e) {}
}
try { delete global.SharedArrayBuffer; } catch (e) {}
global.window = wins;

function dispatch(event, props, targetEl = bodyEl) {
    const list = listeners[event] || [];
    const ev = Object.assign({
        type: event, isTrusted: true, target: targetEl, currentTarget: targetEl, srcElement: targetEl,
        timeStamp: wins.performance.now(), defaultPrevented: false, bubbles: true, cancelable: true,
    }, props);
    for (const fn of list) {
        try { fn(ev); } catch (e) {}
    }
}

// --- Akamai API discovery (name-agnostic) ---------------------------------
// Newer builds are fully string-array obfuscated and expose NO literal `bmak`
// or `form_submit` identifier, so the API object must be found by shape.
function __akShape(o) {
    try {
        if (!o || (typeof o !== 'object' && typeof o !== 'function')) return false;
        return typeof o.form_submit === 'function'
            || typeof o.startTracking === 'function'
            || typeof o.get_cf_value === 'function'
            || typeof o.sd === 'function'
            || typeof o.save === 'function'
            || typeof o.sensor_data === 'string';
    } catch (e) { return false; }
}

function findAkamaiApi() {
    try { if (__akShape(wins.bmak)) return wins.bmak; } catch (e) {}
    const named = ['bmak', 'akam', '_akam', 'bm', 'ak', 'sd', '_sd', 'bmak_api'];
    for (const n of named) { try { if (__akShape(wins[n])) return wins[n]; } catch (e) {} }
    let keys = [];
    try { keys = Object.keys(wins); } catch (e) {}
    for (const k of keys) { try { if (__akShape(wins[k])) return wins[k]; } catch (e) {} }
    try {
        for (const k of Object.getOwnPropertyNames(global)) {
            try { if (__akShape(global[k])) return global[k]; } catch (e) {}
        }
    } catch (e) {}
    return null;
}

function triggerAkamaiApi() {
    const api = findAkamaiApi();
    if (!api) {
        try { process.stdout.write(JSON.stringify({ type: 'debug', stage: 'api_missing' }) + '\n'); } catch (e) {}
        return false;
    }
    for (const fn of ['form_submit', 'startTracking', 'sd', 'save']) {
        try {
            if (typeof api[fn] === 'function') {
                api[fn]();
                try { process.stdout.write(JSON.stringify({ type: 'debug', stage: 'api_called', fn }) + '\n'); } catch (e) {}
                return true;
            }
        } catch (e) {
            try { process.stdout.write(JSON.stringify({ type: 'debug', stage: 'api_throw', fn, error: String(e && e.message || e) }) + '\n'); } catch (_) {}
        }
    }
    try { process.stdout.write(JSON.stringify({ type: 'debug', stage: 'api_no_fn' }) + '\n'); } catch (e) {}
    return false;
}

// --- document lifecycle ----------------------------------------------------
// readyState is already 'complete' when the sensor is evaluated, so a build
// that waits for DOMContentLoaded/load never starts on its own. Fire the
// sequence once; builds that already ran simply have no listener registered.
let __lifecycleFired = false;
function fireDocumentLifecycle() {
    if (__lifecycleFired) return;
    __lifecycleFired = true;
    const docTarget = wins.document || bodyEl;
    dispatch('readystatechange', {}, docTarget);
    dispatch('DOMContentLoaded', {}, docTarget);
    dispatch('load', {}, wins);
    dispatch('pageshow', { persisted: false }, wins);
}

let interactionScheduled = false;
function scheduleHumanInteractions(startOffsetMs = 0) {
    if (interactionScheduled && startOffsetMs === 0) return;
    interactionScheduled = true;

    let t = startOffsetMs;
    const sched = (fn, dt) => {
        t += dt;
        setTimeout(fn, t);
    };

    // Smooth curved mouse trajectory across ~750ms towards username field (x=420, y=310)
    let x = 140, y = 180;
    const steps1 = 28;
    for (let i = 1; i <= steps1; i++) {
        const nx = Math.round(140 + (420 - 140) * (i / steps1) + Math.sin(i * 0.4) * 5);
        const ny = Math.round(180 + (310 - 180) * (i / steps1) + Math.cos(i * 0.3) * 4);
        const mx = nx, my = ny;
        sched(() => {
            dispatch('pointermove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
            dispatch('mousemove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
        }, 22 + ((i * 7) % 15));
        x = nx; y = ny;
    }

    // Click & focus #documento
    const fx1 = x, fy1 = y;
    sched(() => {
        activeEl = fakeInput1;
        dispatch('pointerdown', { clientX: fx1, clientY: fy1, button: 0 }, fakeInput1);
        dispatch('mousedown', { clientX: fx1, clientY: fy1, button: 0 }, fakeInput1);
        dispatch('focus', {}, fakeInput1);
        dispatch('pointerup', { clientX: fx1, clientY: fy1, button: 0 }, fakeInput1);
        dispatch('mouseup', { clientX: fx1, clientY: fy1, button: 0 }, fakeInput1);
        dispatch('click', { clientX: fx1, clientY: fy1, button: 0 }, fakeInput1);
    }, 45);

    const userText = '00000000T';
    for (let i = 0; i < userText.length; i++) {
        const ch = userText[i];
        const code = ch.charCodeAt(0);
        sched(() => {
            dispatch('keydown', { key: ch, code: `Key${ch}`, keyCode: code, which: code, charCode: 0 }, fakeInput1);
            dispatch('keypress', { key: ch, keyCode: code, which: code, charCode: code }, fakeInput1);
            fakeInput1.value += ch;
        }, 48 + ((i * 19) % 35));
        sched(() => {
            dispatch('keyup', { key: ch, code: `Key${ch}`, keyCode: code, which: code, charCode: 0 }, fakeInput1);
        }, 25 + ((i * 11) % 20));
    }

    // Move mouse to password input (x=435, y=385) over ~350ms
    const steps2 = 16;
    for (let i = 1; i <= steps2; i++) {
        const nx = Math.round(fx1 + (435 - fx1) * (i / steps2));
        const ny = Math.round(fy1 + (385 - fy1) * (i / steps2) + Math.sin(i * 0.5) * 3);
        const mx = nx, my = ny;
        sched(() => {
            dispatch('pointermove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
            dispatch('mousemove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
        }, 20 + ((i * 5) % 12));
        x = nx; y = ny;
    }

    const fx2 = x, fy2 = y;
    sched(() => {
        activeEl = fakeInput2;
        dispatch('pointerdown', { clientX: fx2, clientY: fy2, button: 0 }, fakeInput2);
        dispatch('mousedown', { clientX: fx2, clientY: fy2, button: 0 }, fakeInput2);
        dispatch('focus', {}, fakeInput2);
        dispatch('pointerup', { clientX: fx2, clientY: fy2, button: 0 }, fakeInput2);
        dispatch('mouseup', { clientX: fx2, clientY: fy2, button: 0 }, fakeInput2);
        dispatch('click', { clientX: fx2, clientY: fy2, button: 0 }, fakeInput2);
    }, 45);

    const passText = 'Testing12';
    for (let i = 0; i < passText.length; i++) {
        const ch = passText[i];
        const code = ch.charCodeAt(0);
        sched(() => {
            dispatch('keydown', { key: ch, keyCode: code, which: code, charCode: 0 }, fakeInput2);
            dispatch('keypress', { key: ch, keyCode: code, which: code, charCode: code }, fakeInput2);
            fakeInput2.value += ch;
        }, 50 + ((i * 13) % 30));
        sched(() => {
            dispatch('keyup', { key: ch, keyCode: code, which: code, charCode: 0 }, fakeInput2);
        }, 24 + ((i * 7) % 18));
    }

    // Move towards submit button
    const steps3 = 10;
    for (let i = 1; i <= steps3; i++) {
        const mx = Math.round(fx2 + (450 - fx2) * (i / steps3));
        const my = Math.round(fy2 + (460 - fy2) * (i / steps3));
        sched(() => {
            dispatch('mousemove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
        }, 22);
    }
    sched(() => {
        dispatch('pointerdown', { clientX: 450, clientY: 460, button: 0 }, fakeSubmit);
        dispatch('mousedown', { clientX: 450, clientY: 460, button: 0 }, fakeSubmit);
        dispatch('pointerup', { clientX: 450, clientY: 460, button: 0 }, fakeSubmit);
        dispatch('mouseup', { clientX: 450, clientY: 460, button: 0 }, fakeSubmit);
        dispatch('click', { clientX: 450, clientY: 460, button: 0 }, fakeSubmit);
        fireDocumentLifecycle();
        triggerAkamaiApi();
    }, 60);

    // Continue light natural activity in case extra validation XHRs (#9+) are needed before timeout
    for (let wave = 0; wave < 4; wave++) {
        const baseX = 450 + (wave * 18), baseY = 460 - (wave * 12);
        for (let step = 1; step <= 6; step++) {
            const mx = baseX + step * 5;
            const my = baseY + ((step % 2) ? 3 : -2);
            sched(() => {
                dispatch('pointermove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
                dispatch('mousemove', { clientX: mx, clientY: my, pageX: mx, pageY: my, screenX: mx, screenY: my + 80 }, bodyEl);
            }, step === 1 ? 650 : 35);
        }
        sched(() => {
            dispatch('pointerdown', { clientX: baseX + 20, clientY: baseY, button: 0 }, fakeSubmit);
            dispatch('mousedown', { clientX: baseX + 20, clientY: baseY, button: 0 }, fakeSubmit);
            dispatch('pointerup', { clientX: baseX + 20, clientY: baseY, button: 0 }, fakeSubmit);
            dispatch('mouseup', { clientX: baseX + 20, clientY: baseY, button: 0 }, fakeSubmit);
            dispatch('click', { clientX: baseX + 20, clientY: baseY, button: 0 }, fakeSubmit);
        }, 40);
    }
}

const scriptSrc = fs.readFileSync(initData.script_path, 'utf-8');
try { wins.fetch = __bridgeFetch; } catch (e) {}
if (isFirefox) {
    // window.chrome and the webkit* aliases are Chromium-only. Their presence is
    // one of the cheapest bot tells Akamai has, so drop them for a Firefox run.
    try { delete wins.chrome; } catch (e) {}
    try { delete wins.webkitAudioContext; } catch (e) {}
    try { delete wins.webkitOfflineAudioContext; } catch (e) {}
    try { if (wins.Navigator && wins.Navigator.prototype) delete wins.Navigator.prototype.webkitGetUserMedia; } catch (e) {}
}
try { if (!wins.Request) wins.Request = function (u, o) { this.url = u; if (o) { this.method = o.method; this.body = o.body; this.headers = o.headers; } }; } catch (e) {}
try { if (!wins.Headers) wins.Headers = function (h) { var self = this; self._h = h || {}; self.get = function (k) { return self._h[k]; }; self.set = function (k, v) { self._h[k] = v; }; self.forEach = function (fn) { for (var k in self._h) fn(self._h[k], k); }; }; } catch (e) {}
try {
    let __pre = [];
    try { __pre = Object.keys(wins); } catch (e) {}
    eval(scriptSrc);
    try {
        const __post = Object.keys(wins);
        const __added = __post.filter(k => __pre.indexOf(k) === -1);
        const __sample = {};
        for (const k of __added.slice(0, 60)) {
            try {
                const v = wins[k];
                __sample[k] = (typeof v === 'function') ? 'fn'
                    : (v && typeof v === 'object') ? ('obj:' + Object.keys(v).slice(0, 12).join(','))
                    : (typeof v) + ':' + String(v).slice(0, 40);
            } catch (e) { __sample[k] = 'err'; }
        }
        process.stdout.write(JSON.stringify({
            type: 'debug', stage: 'eval_ok',
            api: __akShape(findAkamaiApi()),
            preKeys: __pre.length, postKeys: __post.length,
            added: __added.length, sample: __sample
        }) + '\n');
    } catch (e) {}
} catch (__evalErr) {
    try {
        process.stdout.write(JSON.stringify({
            type: 'debug', stage: 'eval_throw',
            error: String((__evalErr && __evalErr.message) || __evalErr),
            stack: String((__evalErr && __evalErr.stack) || '').slice(0, 500)
        }) + '\n');
    } catch (e) {}
}

// readyState is already 'complete', so DOMContentLoaded/load will never fire
// on their own. Builds that defer their bootstrap to those events stay inert
// (no sensor, _abck stuck at ~-1~) unless the lifecycle is dispatched here.
setTimeout(() => { try { fireDocumentLifecycle(); } catch (e) {} }, 3);

// Chrome desktop fires one initial null devicemotion/deviceorientation pair ~165ms after load
setTimeout(() => {
    dispatch('devicemotion', {
        acceleration: { x: null, y: null, z: null },
        accelerationIncludingGravity: { x: null, y: null, z: null },
        rotationRate: { alpha: null, beta: null, gamma: null },
        interval: 16
    }, wins);
}, 85);
setTimeout(() => {
    dispatch('deviceorientation', { alpha: null, beta: null, gamma: null, absolute: false }, wins);
}, 87);

// Wait past t=2050ms so Akamai's async SharedWorker/challenge task (ajt=10,1) completes naturally before interaction/submit
scheduleHumanInteractions(700);
setTimeout(() => { try { rl.close(); } catch (e) {} process.exit(0); }, initData.max_vm_ms || 6000);
'''


def _extract_telemetry_path(html: str, fallback_path: Optional[str]) -> Optional[str]:
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
        src = m.group(1).strip()
        if re.match(r'^/[A-Za-z0-9_-]{2,}/[A-Za-z0-9_-]{2,}/', src) and not src.endswith('.js'):
            return src
        if src.startswith('http') and not src.endswith('.js') and len(urlparse(src).path.split('/')) >= 5:
            return src
    m2 = re.search(r'(/[A-Za-z0-9_-]{6,18}/[A-Za-z0-9_-]{6,18}/[A-Za-z0-9_-]{1,8}/[A-Za-z0-9_/-]{12,})', html)
    if m2:
        cand = m2.group(1)
        if not cand.endswith('.js'):
            return cand
    return fallback_path


AKAMAI_SCRIPT_MARKERS = (
    "bmak", "sensor_data", "_abck", "akam", "cf_value",
    "starttracking", "get_cf_value", "sdjs", "challenges",
)
AKAMAI_MIN_SCRIPT_LEN = 5000
STATIC_EXT_RE = re.compile(r'\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map|json|xml|mp4)(?:$|[?#])', re.I)


AKAMAI_PATH_RE = re.compile(r'/akam/\d+/', re.I)


def _looks_like_akamai_script(body: str, url: str = "", content_type: str = "") -> bool:
    """
    Content-level validation: is this body really the Akamai v3 telemetry script?

    Modern Akamai builds are hex-escaped and contain NO literal 'bmak' /
    'sensor_data' strings, so marker counting alone rejects genuine scripts.
    The canonical /akam/<ver>/<hash> endpoint plus JS content-type and the
    \\xNN obfuscation density are far more reliable signals.
    """
    if not body or len(body) < 2000:
        return False

    path = urlparse(url).path if url else ""
    low = body.lower()
    ct = (content_type or "").lower()

    # 1) canonical Akamai Bot Manager script endpoint
    if AKAMAI_PATH_RE.search(path):
        return "javascript" in ct or "\\x" in body[:8000] or len(body) >= 5000

    # 2) an HTML error/404 page is never the script
    if "<!doctype html" in low[:512] or "<html" in low[:512]:
        return "bmak" in low and "sensor_data" in low

    # 3) classic marker-dense builds
    if sum(1 for marker in AKAMAI_SCRIPT_MARKERS if marker in low) >= 3:
        return True

    # 4) hex-escape obfuscation density (modern builds)
    if len(body) >= AKAMAI_MIN_SCRIPT_LEN and body.count("\\x") >= 150:
        return True

    return False


def _sensor_strength(body: str) -> int:
    """
    Score how likely a fetched body is the *real* Akamai sensor script rather
    than the small bootstrap/loader that some deployments serve on
    /akam/<ver>/<hash>.

    >= 2 means "confident this is the sensor"; anything lower is only used as a
    last-resort fallback.  Picking the loader by mistake leaves the VM inert
    (zero telemetry POSTs) and _abck stuck at ~-1~.
    """
    if not body:
        return 0
    score = 0
    n = len(body)
    if "sensor_data" in body:
        score += 3
    if body.count("bmak") >= 5:
        score += 3
    elif "bmak" in body:
        score += 1
    if any(tok in body for tok in ("form_submit", "get_cf_value", "startTracking", "cf_value")):
        score += 1
    if n >= 150000:
        score += 2
    elif n >= 60000:
        score += 1
    if body.count("\\x") >= 500:
        score += 1
    return score


def _collect_script_candidates(
    html: str,
    origin: str,
    explicit_path: Optional[str] = None,
    fallback_path: Optional[str] = None,
    max_candidates: int = 8,
) -> List[str]:
    """
    Build a ranked, de-duplicated list of absolute candidate URLs for the
    Akamai telemetry script. Ranking favours extensionless multi-segment paths
    (the Akamai shape); known static assets are tried last.
    """
    ordered: List[str] = []
    seen: set = set()
    origin_host = urlparse(origin).netloc.lower()

    text = html or ""

    # Site navigation routes are never the telemetry endpoint, yet they match
    # the loose path regexes below and every miss costs a full round-trip
    # through a (usually slow) residential proxy plus a huge 404 body.
    # Anything published as an <a href> is excluded up front.
    route_paths: set = set()
    for m in re.finditer(r'<a[^>]+href=["\']([^"\'#?]+)', text, re.I):
        href = m.group(1).strip()
        path = urlparse(href).path if href.startswith("http") else href
        if path.startswith("/"):
            route_paths.add(path.rstrip("/") or "/")

    def add(raw: Optional[str], allow_foreign: bool = False) -> None:
        if not raw or not isinstance(raw, str):
            return
        raw = raw.strip().strip('"\'')
        if not raw or len(raw) > 400:
            return
        if any(ch in raw for ch in ("\r", "\n", "\t", " ", "<", ">", "'", '"', "\\")):
            return
        if raw.startswith("//"):
            raw = "https:" + raw
        if raw.startswith("http://") or raw.startswith("https://"):
            absolute = raw
            if not allow_foreign and urlparse(absolute).netloc.lower() != origin_host:
                return
        elif raw.startswith("/"):
            absolute = origin + raw
        else:
            return
        if not allow_foreign and urlparse(absolute).path.rstrip("/") in route_paths:
            return
        if absolute in seen:
            return
        seen.add(absolute)
        ordered.append(absolute)

    # 1) explicit caller-supplied path always wins
    if explicit_path:
        add(explicit_path, allow_foreign=True)

    primary: List[str] = []
    secondary: List[str] = []
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', text, re.I):
        src = m.group(1).strip()
        if not src:
            continue
        if STATIC_EXT_RE.search(src.split("#", 1)[0]):
            secondary.append(src)
        else:
            primary.append(src)

    # 2) deep random-looking paths anywhere in the HTML (Akamai shape)
    loose = re.findall(
        r'(/[A-Za-z0-9_\-]{6,18}/[A-Za-z0-9_\-]{6,18}/[A-Za-z0-9_\-]{1,8}/[A-Za-z0-9_/\-]{12,})',
        text,
    )

    # 3) extensionless path literals embedded in inline JS
    inline = [
        p for p in re.findall(r'["\'](/[A-Za-z0-9_\-]{3,}/[A-Za-z0-9_\-/]{4,})["\']', text)
        if not STATIC_EXT_RE.search(p)
    ]

    # Ranking by *sensor likelihood*, not by path shape alone.
    #
    # The classic Akamai sensor is a long, extensionless, random path with many
    # segments (e.g. /0Z9ruN/B9/3g/xNmW/_FgaEokRXX5wg/3p3fQftSzGhNVf9r/eHQgBwE/...)
    # and is 200-700 KB.  A canonical /akam/<ver>/<hash> is very often only the
    # small (~26 KB) loader/bootstrap, so it must NOT be preferred blindly --
    # doing that silently produces an inert VM and an _abck stuck at ~-1~.
    def _rank(src: str) -> Tuple[int, int]:
        path = urlparse(src).path if "://" in src else src
        segs = len([p for p in path.split("/") if p])
        if AKAMAI_PATH_RE.search(path):
            return (1, -segs)          # loader shape: after the long random paths
        if segs >= 4:
            return (0, -segs)          # long random path: strongest sensor signal
        return (2, -segs)

    primary.sort(key=_rank)

    for src in primary:
        add(src)
    for src in loose:
        add(src)
    for src in inline:
        add(src)
    if fallback_path:
        add(fallback_path, allow_foreign=True)
    for src in secondary:
        add(src)

    return ordered[:max_candidates]


def _extract_title(html: str, default_title: str) -> str:
    m = re.search(r'<title[^>]*>(.*?)</title>', html, re.I | re.S)
    if m:
        txt = re.sub(r'\s+', ' ', m.group(1)).strip()
        if txt:
            return txt
    return default_title


def _spawn_reader_threads(proc: subprocess.Popen, verbose: bool) -> Tuple[queue.Queue, threading.Thread]:
    out_q: queue.Queue = queue.Queue()

    def _read_stdout() -> None:
        try:
            assert proc.stdout is not None
            for raw_line in iter(proc.stdout.readline, ''):
                out_q.put(raw_line)
        except Exception:
            pass
        finally:
            out_q.put(None)

    def _drain_stderr() -> None:
        try:
            assert proc.stderr is not None
            for raw_line in iter(proc.stderr.readline, ''):
                if verbose and raw_line.strip():
                    print(f"[VM STDERR] {raw_line.rstrip()}", file=sys.stderr, flush=True)
        except Exception:
            pass

    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    t_out.start()
    t_err.start()
    return out_q, t_out


class AkamaiRequestsSolver:
    """
    Pure-requests + headless Node VM Akamai Bot Manager v3 telemetry solver.
    Zero browser runtime; converts unvalidated _abck (~-1~) into validated _abck (~0~).
    """

    def __init__(
        self,
        session: Optional[requests.Session] = None,
        proxy: Optional[str] = None,
        node_bin: str = "node",
        impersonate: str = DEFAULT_IMPERSONATE,
        accept_language: Optional[str] = None,
        js_langs: Optional[List[str]] = None,
        verbose: bool = False,
        ua: Optional[str] = None,
        sec_ch_ua: Optional[str] = None,
        send_client_hints: Optional[bool] = None,
        browser_family: Optional[str] = None,
    ) -> None:
        self.session = session or requests.Session(impersonate=impersonate)
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.node_bin = node_bin
        self.impersonate = impersonate
        self.accept_language = accept_language or "es-ES,es;q=0.9,en;q=0.8"
        self.js_langs = js_langs or ["es-ES", "es", "en"]
        self.verbose = verbose
        self.ua = ua or DEFAULT_UA
        self.sensor_rejected = False

        # The VM must synthesise the SAME browser the UA header advertises,
        # otherwise the sensor contradicts the UA and Akamai keeps _abck at ~-1~.
        if browser_family:
            self.browser_family = str(browser_family).lower()
        else:
            _u = self.ua.lower()
            if "firefox/" in _u:
                self.browser_family = "firefox"
            elif "safari/" in _u and "chrome/" not in _u and "chromium/" not in _u:
                self.browser_family = "safari"
            else:
                self.browser_family = "chrome"

        if send_client_hints is None and self.browser_family in ("firefox", "safari"):
            send_client_hints = False

        if send_client_hints is False:
            # Firefox / Safari never emit Sec-Ch-Ua*. Sending them next to a
            # non-Chrome UA is an instant Akamai fingerprint mismatch.
            self.sec_ch_ua = ""
        else:
            self.sec_ch_ua = sec_ch_ua if sec_ch_ua is not None else DEFAULT_SEC_CH_UA

    def _client_hint_headers(self) -> Dict[str, str]:
        """Chrome-only client hints; empty for non-Chrome UAs."""
        if not self.sec_ch_ua:
            return {}
        return {
            "Sec-Ch-Ua": self.sec_ch_ua,
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
        }

    def generate_xor85_fingerprint(self, ua: str = DEFAULT_UA) -> str:
        raw_fp = (
            f"fpua={ua}|Win32&fpsc=24|1920|1080|1920|1040&"
            f"fpsw=internal-pdf-viewer|internal-pdf-viewer|internal-pdf-viewer|internal-pdf-viewer|internal-pdf-viewer&"
            f"fppi=&fptz=-60&fpln=es-ES|||&"
            f"fpcp=01110111111111111111110111111111111011110111111111111111111011111010&"
            f"fpvc=&fpvs=2&inc=0&fpts=&fptg="
        )
        buf = bytes([ord(c) ^ 85 for c in raw_fp])
        return "_v02" + base64.b64encode(buf).decode("ascii")

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg, flush=True)

    def _resilient_get(
        self,
        url: str,
        headers: Dict[str, str],
        timeout: float = 15.0,
        tries: int = 3,
        allow_redirects: bool = True,
        backoff: float = 0.5,
    ) -> Any:
        """
        Residential / rotating proxies drop connections constantly (curl 7/18/28/
        35/52/56, TLS resets, empty replies). Retry TRANSPORT failures only — an
        HTTP status code is a real answer from the edge and is never retried.
        """
        last_exc: Optional[Exception] = None
        for attempt in range(1, tries + 1):
            try:
                return self.session.get(
                    url, headers=headers, timeout=timeout, allow_redirects=allow_redirects
                )
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                msg = str(exc)
                name = type(exc).__name__
                transient = name in ("ConnectionError", "Timeout", "SSLError", "OSError") or any(
                    tok in msg for tok in (
                        "curl: (7)", "curl: (18)", "curl: (28)", "curl: (35)", "curl: (52)",
                        "curl: (55)", "curl: (56)", "reset", "timed out", "timeout",
                        "Connection aborted", "Empty reply", "temporarily",
                    )
                )
                if not transient or attempt >= tries:
                    raise
                self._log(f"  [net] {name} attempt {attempt}/{tries} for {url} — retrying")
                time.sleep(backoff * attempt)
        if last_exc:
            raise last_exc
        raise RuntimeError("unreachable")

    def solve_session(
        self,
        target_url: str = DEFAULT_TARGET_URL,
        entry_url: Optional[str] = None,
        telemetry_path: Optional[str] = None,
        timeout: float = 10.0,
        max_posts: int = 6,
    ) -> Tuple[bool, str, Dict[str, str]]:
        nav_headers = {
            "User-Agent": self.ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "Accept-Language": self.accept_language,
            **self._client_hint_headers(),
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }

        if entry_url:
            self._log(f"[1a] GET entry URL: {entry_url}")
            r_entry = self._resilient_get(entry_url, nav_headers, timeout=20, tries=3)
            nav_url = str(r_entry.url)
            r_page = r_entry
            if target_url and urlparse(nav_url).netloc != urlparse(target_url).netloc:
                self._log(f"[1b] GET target URL: {target_url}")
                r_page = self._resilient_get(target_url, nav_headers, timeout=20, tries=3)
        else:
            self._log(f"[1] GET target URL: {target_url}")
            r_page = self._resilient_get(target_url, nav_headers, timeout=20, tries=3)

        final_url = str(r_page.url)
        effective_url = final_url if ("#" in final_url or "#" not in target_url) else target_url
        parsed = urlparse(effective_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        referer_base = effective_url.split("#")[0]

        cookies = self.session.cookies.get_dict()
        self._log(f"  GET status={r_page.status_code}, html={len(r_page.text)}B, init_abck_tail={cookies.get('_abck', '')[-25:]}")

        fallback = telemetry_path or (DEFAULT_TELEMETRY_PATH if "movistar.es" in parsed.netloc.lower() else None)

        script_headers = {
            "User-Agent": self.ua,
            "Accept": "*/*",
            "Accept-Language": self.accept_language,
            "Referer": referer_base,
            **self._client_hint_headers(),
            "Sec-Fetch-Dest": "script",
            "Sec-Fetch-Mode": "no-cors",
            "Sec-Fetch-Site": "same-origin",
        }

        # The old single-regex guess produced 404s on hosts whose telemetry path
        # shape differs from movistar's. Collect ranked candidates and accept the
        # first one whose BODY actually contains Akamai markers.
        candidates = _collect_script_candidates(
            r_page.text,
            origin,
            explicit_path=telemetry_path,
            fallback_path=_extract_telemetry_path(r_page.text, fallback),
        )
        if not candidates:
            raise RuntimeError(
                f"Could not extract Akamai telemetry script URL from {final_url} "
                f"(page_status={r_page.status_code}, html={len(r_page.text)}B)"
            )

        r_script = None
        telemetry_url = None
        probe_log: List[str] = []
        self._log(f"[2] probing {len(candidates)} Akamai script candidate(s)")
        weak_resp = None
        weak_url = ""
        for cand in candidates:
            try:
                resp = self._resilient_get(cand, script_headers, timeout=10, tries=2)
            except Exception as exc:  # noqa: BLE001
                probe_log.append(f"{urlparse(cand).path}->{type(exc).__name__}")
                continue
            body = resp.text or ""
            is_ak = _looks_like_akamai_script(body, cand, resp.headers.get("content-type", ""))
            strength = _sensor_strength(body)
            probe_log.append(
                f"{urlparse(cand).path}->{resp.status_code}/{len(body)}B/ak={int(is_ak)}/s={strength}"
            )
            self._log(
                f"    candidate {cand} status={resp.status_code} len={len(body)} "
                f"akamai={is_ak} strength={strength}"
            )
            if resp.status_code >= 400 or not is_ak:
                continue
            # A strong sensor is taken immediately (fast path). A weak hit --
            # typically the small /akam/<ver>/<hash> loader -- is only kept as a
            # fallback so the remaining candidates still get a chance.
            if strength >= 2:
                r_script = resp
                telemetry_url = cand
                break
            if weak_resp is None:
                weak_resp = resp
                weak_url = cand

        if r_script is None and weak_resp is not None:
            r_script = weak_resp
            telemetry_url = weak_url
            self._log(f"    no strong sensor found - falling back to {weak_url}")

        if r_script is None:
            raise RuntimeError(
                "Failed to fetch Akamai script: no candidate validated as Akamai telemetry. "
                f"page_status={r_page.status_code}, html={len(r_page.text)}B, "
                f"candidates={len(candidates)} -> " + " | ".join(probe_log)
            )
        self._log(f"  Script fetched: {len(r_script.text)} bytes from {telemetry_url}")

        extra_host_headers: Dict[str, str] = {}
        if "movistar.es" in parsed.netloc.lower():
            extra_host_headers["x-security-request"] = "required"

        post_headers = {
            "User-Agent": self.ua,
            "Accept": "*/*",
            "Accept-Language": self.accept_language,
            "Referer": referer_base,
            "Origin": origin,
            "Content-Type": "text/plain;charset=UTF-8",
            **self._client_hint_headers(),
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            **extra_host_headers,
        }

        validated = False
        xhr_count = 0

        with tempfile.TemporaryDirectory(prefix="ak_vm_") as tmpdir:
            script_file = os.path.join(tmpdir, "live_akamai_script.js")
            vm_file = os.path.join(tmpdir, "vm_runtime.js")
            init_file = os.path.join(tmpdir, "init.json")

            with open(script_file, "w", encoding="utf-8") as f:
                f.write(r_script.text)
            with open(vm_file, "w", encoding="utf-8") as f:
                f.write(VM_RUNTIME_JS)

            cookie_str = "; ".join(f"{k}={v}" for k, v in self.session.cookies.get_dict().items())
            with open(init_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "abck": self.session.cookies.get("_abck", ""),
                        "bm_sz": self.session.cookies.get("bm_sz", ""),
                        "cookie_str": cookie_str,
                        "script_path": script_file,
                        "telemetry_url": telemetry_url,
                        "telemetry_path": urlparse(telemetry_url).path,
                        "target_url": effective_url,
                        "referrer": entry_url or "",
                        "doc_title": _extract_title(r_page.text, "Área Cliente – Movistar"),
                        "langs": self.js_langs,
                        "ua": self.ua,
                        "browser": self.browser_family,
                        "chrome_major": DEFAULT_CHROME_MAJOR,
                        "chrome_full": DEFAULT_CHROME_FULL,
                        "not_brand": DEFAULT_NOT_BRAND,
                        "not_brand_ver": DEFAULT_NOT_BRAND_VER,
                        "max_vm_ms": int(max(3000, min(timeout, 9.0) * 1000)),
                    },
                    f,
                )

            self._log("[3] Starting headless Node VM bridge...")
            proc = subprocess.Popen(
                [self.node_bin, vm_file, init_file],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )

            out_q, _ = _spawn_reader_threads(proc, self.verbose)
            deadline = time.monotonic() + timeout
            # If the script never calls XHR we are wasting wall-clock time waiting
            # for a VM that will not produce anything: bail out after a few seconds.
            first_xhr_deadline = time.monotonic() + min(9.0, timeout)
            saw_xhr = False
            prev_abck = ""
            stale_count = 0
            self.sensor_rejected = False

            try:
                while time.monotonic() < deadline:
                    if not saw_xhr and time.monotonic() > first_xhr_deadline:
                        self._log("  [VM] no telemetry within the watchdog window - aborting early")
                        break
                    remaining = max(0.05, min(deadline, first_xhr_deadline if not saw_xhr else deadline)
                                    - time.monotonic())
                    try:
                        line = out_q.get(timeout=remaining)
                    except queue.Empty:
                        break
                    if line is None:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except Exception:
                        self._log(f"[VM OUT] {line}")
                        continue

                    if msg.get("type") == "debug":
                        self._log(f"  [VM DEBUG] {json.dumps({k: v for k, v in msg.items() if k != 'type'})[:4000]}")
                        continue

                    if msg.get("type") == "xhr_request":
                        saw_xhr = True
                        body = msg.get("body")
                        if not isinstance(body, str):
                            body = "" if body is None else str(body)

                        # The bridge also carries fetch()/sendBeacon() traffic now,
                        # whose body is not always the {"sensor_data": ...} JSON.
                        sensor_raw = ""
                        try:
                            parsed = json.loads(body)
                            if isinstance(parsed, dict):
                                sensor_raw = str(parsed.get("sensor_data", "") or "")
                        except Exception:  # noqa: BLE001
                            sensor_raw = ""
                        if not sensor_raw:
                            stripped = body.strip()
                            if re.match(r"^\d+;\d+;", stripped):
                                sensor_raw = stripped
                        if not sensor_raw and "sensor_data=" in body:
                            sensor_raw = unquote(body.split("sensor_data=", 1)[1])

                        if not sensor_raw:
                            # Not a telemetry payload (analytics ping, beacon, ...).
                            # Never forward it to the Akamai endpoint: answer 200 so
                            # the VM keeps running and waits for the real sensor.
                            self._log(
                                f"  [XHR skipped @t={msg.get('t')}ms] url={msg.get('url','')[:80]} "
                                f"len={len(body)} - not a sensor payload"
                            )
                            reply = json.dumps({
                                "type": "xhr_response", "id": msg["id"], "status": 200,
                                "body": "", "cookie_str": "", "done": False,
                            }) + "\n"
                            if proc.stdin:
                                proc.stdin.write(reply)
                                proc.stdin.flush()
                            continue

                        xhr_count += 1
                        parts = sensor_raw.split(";")
                        self._log(
                            f"  [XHR #{xhr_count} @t={msg.get('t')}ms] len={len(sensor_raw)}, parts={len(parts)}, hdr={';'.join(parts[:7])}"
                        )

                        req_url = msg.get("url", telemetry_url)
                        if not req_url.startswith("http"):
                            req_url = origin + (req_url if req_url.startswith("/") else "/" + req_url)

                        merged_headers = dict(post_headers)
                        for hk, hv in (msg.get("headers") or {}).items():
                            if hk.lower() != "content-type":
                                merged_headers[hk] = hv

                        resp = self.session.post(req_url, data=body, headers=merged_headers, timeout=15)
                        new_abck = self.session.cookies.get("_abck", "")
                        self._log(
                            f"    POST status={resp.status_code}, resp={resp.text.strip()[:120]}, tail={new_abck[-32:]}, ~0~={'~0~' in new_abck}"
                        )

                        # Akamai keeps returning HTTP 201 {"success":true} even while it
                        # silently rejects the sensor: the tell is that _abck never moves.
                        # Once it has been frozen for a few posts the exit IP is bad for
                        # this target, so stop burning requests and let the caller rotate.
                        if new_abck and new_abck == prev_abck:
                            stale_count += 1
                        else:
                            stale_count = 0
                        prev_abck = new_abck
                        if stale_count >= 3:
                            self._log(
                                f"    _abck frozen for {stale_count + 1} posts - sensor is being "
                                f"rejected (exit IP reputation / geo), aborting early"
                            )
                            self.sensor_rejected = True

                        new_cookie_str = "; ".join(f"{k}={v}" for k, v in self.session.cookies.get_dict().items())
                        done = ("~0~" in new_abck) or (xhr_count >= max_posts) or self.sensor_rejected
                        reply = json.dumps(
                            {
                                "type": "xhr_response",
                                "id": msg["id"],
                                "status": resp.status_code,
                                "body": resp.text,
                                "cookie_str": new_cookie_str,
                                "done": done,
                            }
                        ) + "\n"
                        if proc.stdin:
                            proc.stdin.write(reply)
                            proc.stdin.flush()

                        if "~0~" in new_abck:
                            validated = True
                            break
                        if done:
                            break
            finally:
                try:
                    if proc.stdin and not proc.stdin.closed:
                        proc.stdin.write(json.dumps({"type": "exit"}) + "\n")
                        proc.stdin.flush()
                        proc.stdin.close()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass

        final_cookies = self.session.cookies.get_dict()
        return validated, final_cookies.get("_abck", ""), final_cookies


def main() -> int:
    parser = argparse.ArgumentParser(description="Pure requests + Node VM Akamai Bot Manager v3 Solver")
    parser.add_argument("--url", default=DEFAULT_TARGET_URL, help="Target page URL")
    parser.add_argument("--entry", default=None, help="Optional entry/OIDC URL to hit before target")
    parser.add_argument("--proxy", default=None, help="Optional HTTP/SOCKS proxy URL")
    parser.add_argument("--telemetry-path", default=None, help="Optional explicit Akamai script path")
    parser.add_argument("--timeout", type=float, default=10.0, help="Solver timeout in seconds")
    parser.add_argument("--max-posts", type=int, default=6, help="Maximum sensor POST count")
    parser.add_argument("--lang", default="es-ES,es;q=0.9,en;q=0.8", help="Accept-Language header")
    parser.add_argument("--json", action="store_true", help="Output JSON payload")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose sensor logging")
    args = parser.parse_args()

    js_langs = [p.split(";")[0].strip() for p in args.lang.split(",") if p.split(";")[0].strip()]
    solver = AkamaiRequestsSolver(
        proxy=args.proxy,
        accept_language=args.lang,
        js_langs=js_langs or ["es-ES", "es", "en"],
        verbose=args.verbose,
    )
    ok, valid_cookie, all_c = solver.solve_session(
        target_url=args.url,
        entry_url=args.entry,
        telemetry_path=args.telemetry_path,
        timeout=args.timeout,
        max_posts=args.max_posts,
    )

    if args.json:
        print(json.dumps({"validated": ok, "abck": valid_cookie, "cookies": all_c}, ensure_ascii=False))
    else:
        print(f"Validation status: {ok}")
        print(f"_abck: {valid_cookie}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

