/**
 * InMapper Fingerprint v1.0.0
 * FingerprintJS tabanlı unique visitor ID oluşturucu plugin
 *
 * Kullanım:
 *   <script src="https://openfpcdn.io/fingerprintjs/v4/iife.min.js"></script>
 *   <script src="inmapper-fingerprint.js"></script>
 *   <script>
 *     var fingerprint = new InMapperFingerprint({
 *       autoInit: true,
 *       cache: true,
 *       debug: false,
 *       onInit: function() {
 *         console.log('Fingerprint hesaplanmaya başladı');
 *       },
 *       onComplete: function(result) {
 *         console.log('ID:', result.id);
 *       },
 *       onError: function(error) {
 *         console.error('Hata:', error);
 *       }
 *     });
 *
 *     // Manuel çağrı (autoInit: false ise)
 *     fingerprint.generate().then(function(result) {
 *       console.log(result.id);
 *     });
 *   </script>
 */

(function (root, factory) {
  if (typeof define === 'function' && define.amd) {
    define([], factory);
  } else if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.InMapperFingerprint = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // -------------------------------------------------------
  // Hash Utilities
  // -------------------------------------------------------

  /**
   * Objeyi her zaman aynı sırada string'e çevirir (deterministic)
   */
  function stableStringify(obj) {
    if (obj === null || obj === undefined) return 'null';
    if (typeof obj !== 'object') return JSON.stringify(obj);
    if (Array.isArray(obj)) {
      return '[' + obj.map(stableStringify).join(',') + ']';
    }
    var keys = Object.keys(obj).sort();
    return '{' + keys.map(function (k) {
      return JSON.stringify(k) + ':' + stableStringify(obj[k]);
    }).join(',') + '}';
  }

  /**
   * SHA-256 hash (Web Crypto API)
   */
  function sha256(message) {
    var buffer = new TextEncoder().encode(message);
    return crypto.subtle.digest('SHA-256', buffer).then(function (hashBuffer) {
      var bytes = new Uint8Array(hashBuffer);
      var hex = '';
      for (var i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, '0');
      }
      return hex;
    });
  }

  /**
   * FingerprintJS component'lerini { key: value } objesine düzleştirir
   */
  function flatten(components) {
    var result = {};
    var keys = Object.keys(components);
    for (var i = 0; i < keys.length; i++) {
      var c = components[keys[i]];
      result[keys[i]] = c && c.value !== undefined ? c.value : c;
    }
    return result;
  }

  // -------------------------------------------------------
  // InMapperFingerprint Class
  // -------------------------------------------------------

  /**
   * @class InMapperFingerprint
   * @param {object} options - Yapılandırma seçenekleri
   * @param {boolean} [options.autoInit=false] - Otomatik olarak init çağır
   * @param {boolean} [options.cache=true] - Sonuçları cache'le
   * @param {boolean} [options.debug=false] - Debug modunu aç
   * @param {function} [options.onInit] - Fingerprint hesaplanmaya başladığında
   * @param {function} [options.onComplete] - Fingerprint başarıyla oluşturulduğunda
   * @param {function} [options.onError] - Hata oluştuğunda
   * @param {function} [options.onChange] - Fingerprint değiştiğinde (yeniden hesaplamada)
   */
  function InMapperFingerprint(options) {
    this.options = this._mergeOptions(options || {});
    this._cache = null;
    this._isGenerating = false;

    // autoInit ise hemen başlat
    if (this.options.autoInit) {
      this.init();
    }
  }

  /**
   * Varsayılan options ile merge et
   */
  InMapperFingerprint.prototype._mergeOptions = function (userOptions) {
    var defaults = {
      autoInit: false,
      cache: true,
      debug: false,
      onInit: null,
      onComplete: null,
      onError: null,
      onChange: null,
    };

    var merged = {};
    for (var key in defaults) {
      merged[key] = userOptions.hasOwnProperty(key) ? userOptions[key] : defaults[key];
    }
    return merged;
  };

  /**
   * Callback çağır (varsa)
   */
  InMapperFingerprint.prototype._trigger = function (callbackName, data) {
    var callback = this.options[callbackName];
    if (typeof callback === 'function') {
      try {
        callback.call(this, data);
      } catch (e) {
        console.error('[InMapperFingerprint] Callback error (' + callbackName + '):', e);
      }
    }
  };

  /**
   * Plugin'i başlat (autoInit: true için)
   */
  InMapperFingerprint.prototype.init = function () {
    var self = this;
    this.generate().catch(function (err) {
      // Hata zaten onError'da handle ediliyor
      if (self.options.debug) {
        console.error('[InMapperFingerprint] init() hatası:', err);
      }
    });
    return this;
  };

  /**
   * Fingerprint üret
   * @returns {Promise<{ id: string, visitorId: string, components: object, duration: number }>}
   */
  InMapperFingerprint.prototype.generate = function () {
    var self = this;

    // Cache varsa döndür
    if (this.options.cache && this._cache) {
      return Promise.resolve(this._cache);
    }

    // Zaten generate ediliyor mu?
    if (this._isGenerating) {
      return new Promise(function (resolve) {
        var interval = setInterval(function () {
          if (!self._isGenerating) {
            clearInterval(interval);
            resolve(self._cache);
          }
        }, 50);
      });
    }

    // FingerprintJS kontrolü
    if (typeof FingerprintJS === 'undefined') {
      var error = new Error(
        '[InMapperFingerprint] FingerprintJS bulunamadı. ' +
        'Lütfen bu script\'ten önce FingerprintJS\'i yükleyin:\n' +
        '<script src="https://openfpcdn.io/fingerprintjs/v4/iife.min.js"></script>'
      );
      this._trigger('onError', error);
      return Promise.reject(error);
    }

    this._isGenerating = true;
    this._trigger('onInit');

    var start = performance.now();

    return FingerprintJS.load()
      .then(function (fp) {
        return fp.get();
      })
      .then(function (fpResult) {
        var flat = flatten(fpResult.components);

        var hashInput = {
          visitorId: fpResult.visitorId,
          components: flat,
        };

        return sha256(stableStringify(hashInput)).then(function (hash) {
          var duration = Math.round(performance.now() - start);

          var result = {
            id: hash,
            visitorId: fpResult.visitorId,
            components: flat,
            duration: duration,
            timestamp: Date.now(),
          };

          self._isGenerating = false;

          // onChange callback (eğer ID değiştiyse)
          if (self._cache && self._cache.id !== result.id) {
            self._trigger('onChange', result);
          }

          // Cache güncelle
          if (self.options.cache) {
            self._cache = result;
          }

          // Debug log
          if (self.options.debug) {
            console.log('[InMapperFingerprint] ID:', hash);
            console.log('[InMapperFingerprint] Süre:', duration + 'ms');
            console.log('[InMapperFingerprint] Sinyal sayısı:', Object.keys(flat).length);
            console.log('[InMapperFingerprint] Veriler:', flat);
          }

          self._trigger('onComplete', result);

          return result;
        });
      })
      .catch(function (err) {
        self._isGenerating = false;
        self._trigger('onError', err);
        throw err;
      });
  };

  /**
   * Cache'lenmiş sonucu döndür (varsa)
   * @returns {object|null}
   */
  InMapperFingerprint.prototype.getCached = function () {
    return this._cache;
  };

  /**
   * Cache'i temizle
   * @returns {InMapperFingerprint}
   */
  InMapperFingerprint.prototype.reset = function () {
    this._cache = null;
    return this;
  };

  /**
   * ID'yi döndür (cache'den, yoksa null)
   * @returns {string|null}
   */
  InMapperFingerprint.prototype.getId = function () {
    return this._cache ? this._cache.id : null;
  };

  /**
   * Yeniden hesapla (cache bypass)
   * @returns {Promise}
   */
  InMapperFingerprint.prototype.refresh = function () {
    this.reset();
    return this.generate();
  };

  /**
   * Plugin'i yok et
   */
  InMapperFingerprint.prototype.destroy = function () {
    this._cache = null;
    this._isGenerating = false;
    this.options = null;
  };

  // -------------------------------------------------------
  // Statik metodlar (eski API ile geriye uyumluluk için)
  // -------------------------------------------------------

  /**
   * Hızlı kullanım için statik metod
   * @param {object} options
   * @returns {Promise}
   */
  InMapperFingerprint.get = function (options) {
    var instance = new InMapperFingerprint(options);
    return instance.generate();
  };

  /**
   * Versiyon
   */
  InMapperFingerprint.version = '1.0.0';

  return InMapperFingerprint;
});
