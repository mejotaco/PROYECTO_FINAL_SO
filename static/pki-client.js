(function () {
  "use strict";

  var databaseName = "pki-client-keys";
  var storeName = "keys";
  var objectUrls = [];

  function openKeyDatabase() {
    return new Promise(function (resolve, reject) {
      var request = indexedDB.open(databaseName, 1);
      request.onupgradeneeded = function () {
        request.result.createObjectStore(storeName, { keyPath: "id" });
      };
      request.onsuccess = function () {
        resolve(request.result);
      };
      request.onerror = function () {
        reject(request.error || new Error("No se pudo abrir el almacenamiento local."));
      };
    });
  }

  function storeKeyPair(id, pair) {
    return openKeyDatabase().then(function (database) {
      return new Promise(function (resolve, reject) {
        var transaction = database.transaction(storeName, "readwrite");
        transaction.objectStore(storeName).put({
          id: id,
          privateKey: pair.privateKey,
          publicKey: pair.publicKey
        });
        transaction.oncomplete = function () {
          database.close();
          resolve();
        };
        transaction.onerror = function () {
          database.close();
          reject(transaction.error || new Error("No se pudieron guardar las llaves localmente."));
        };
        transaction.onabort = function () {
          database.close();
          reject(transaction.error || new Error("Se canceló el guardado local de las llaves."));
        };
      });
    });
  }

  function readKeyPair(id) {
    return openKeyDatabase().then(function (database) {
      return new Promise(function (resolve, reject) {
        var transaction = database.transaction(storeName, "readonly");
        var request = transaction.objectStore(storeName).get(id);
        request.onsuccess = function () {
          database.close();
          resolve(request.result || null);
        };
        request.onerror = function () {
          database.close();
          reject(request.error || new Error("No se pudieron leer las llaves locales."));
        };
      });
    });
  }

  function removeKeyPair(id) {
    return openKeyDatabase().then(function (database) {
      return new Promise(function (resolve, reject) {
        var transaction = database.transaction(storeName, "readwrite");
        transaction.objectStore(storeName).delete(id);
        transaction.oncomplete = function () {
          database.close();
          resolve();
        };
        transaction.onerror = function () {
          database.close();
          reject(transaction.error || new Error("No se pudo limpiar la llave local."));
        };
      });
    });
  }

  function concatenate(parts) {
    var length = parts.reduce(function (total, part) {
      return total + part.length;
    }, 0);
    var result = new Uint8Array(length);
    var offset = 0;
    parts.forEach(function (part) {
      result.set(part, offset);
      offset += part.length;
    });
    return result;
  }

  function encodeLength(length) {
    if (length < 128) return Uint8Array.of(length);
    var bytes = [];
    while (length > 0) {
      bytes.unshift(length & 255);
      length = Math.floor(length / 256);
    }
    return Uint8Array.from([128 | bytes.length].concat(bytes));
  }

  function der(tag, content) {
    return concatenate([Uint8Array.of(tag), encodeLength(content.length), content]);
  }

  function sequence() {
    return der(48, concatenate(Array.prototype.slice.call(arguments)));
  }

  function encodeBase128(number) {
    var value = BigInt(number);
    var bytes = [Number(value & 127n)];
    value >>= 7n;
    while (value > 0n) {
      bytes.unshift(Number(value & 127n) | 128);
      value >>= 7n;
    }
    return bytes;
  }

  function objectIdentifier(value) {
    var arcs = value.split(".").map(function (arc) { return BigInt(arc); });
    var bytes = encodeBase128(arcs[0] * 40n + arcs[1]);
    arcs.slice(2).forEach(function (arc) {
      bytes = bytes.concat(encodeBase128(arc));
    });
    return der(6, Uint8Array.from(bytes));
  }

  function makeName(identity) {
    var encoder = new TextEncoder();
    var attributes = [
      ["2.5.4.6", 19, identity.pais],
      ["2.5.4.8", 12, identity.estado],
      ["2.5.4.7", 12, identity.ciudad],
      ["2.5.4.10", 12, identity.organizacion]
    ];
    if (identity.unidad) attributes.push(["2.5.4.11", 12, identity.unidad]);
    attributes.push(["2.5.4.3", 12, identity.nombre]);
    attributes.push(["1.2.840.113549.1.9.1", 22, identity.correo]);
    return sequence.apply(null, attributes.map(function (attribute) {
      return der(49, sequence(
        objectIdentifier(attribute[0]),
        der(attribute[1], encoder.encode(attribute[2]))
      ));
    }));
  }

  async function createCsr(identity, keyPair) {
    var publicKeyInfo = new Uint8Array(
      await crypto.subtle.exportKey("spki", keyPair.publicKey)
    );
    var requestInfo = sequence(
      der(2, Uint8Array.of(0)),
      makeName(identity),
      publicKeyInfo,
      der(160, new Uint8Array(0))
    );
    var signature = new Uint8Array(
      await crypto.subtle.sign(
        { name: "RSASSA-PKCS1-v1_5" },
        keyPair.privateKey,
        requestInfo
      )
    );
    var signatureAlgorithm = sequence(
      objectIdentifier("1.2.840.113549.1.1.13"),
      der(5, new Uint8Array(0))
    );
    var request = sequence(
      requestInfo,
      signatureAlgorithm,
      der(3, concatenate([Uint8Array.of(0), signature]))
    );
    return pem("CERTIFICATE REQUEST", request);
  }

  function toBase64(bytes) {
    var binary = "";
    for (var index = 0; index < bytes.length; index += 1) {
      binary += String.fromCharCode(bytes[index]);
    }
    return btoa(binary);
  }

  function pem(label, bytes) {
    var encoded = toBase64(bytes);
    var lines = encoded.match(/.{1,64}/g) || [];
    return "-----BEGIN " + label + "-----\n" +
      lines.join("\n") + "\n-----END " + label + "-----\n";
  }

  function createKeyId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)))
      .map(function (value) { return value.toString(16).padStart(2, "0"); })
      .join("");
  }

  function setupCsrForm() {
    var form = document.querySelector("form[data-browser-csr]");
    if (!form) return;

    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
        return;
      }
      var button = form.querySelector('button[type="submit"]');
      var message = document.getElementById("pki-generacion-mensaje");
      var originalText = button.textContent;
      button.disabled = true;
      button.textContent = "Generando llave y CSR…";
      message.textContent = "La llave privada se guardará únicamente en este navegador.";

      try {
        if (!window.crypto || !crypto.subtle || !window.indexedDB) {
          throw new Error("Este navegador no permite generar y guardar llaves de forma segura.");
        }
        var identity = {
          nombre: form.querySelector('[name="nombre"]').value.trim(),
          correo: form.querySelector('[name="correo"]').value.trim(),
          unidad: form.querySelector('[name="unidad"]').value.trim(),
          organizacion: form.dataset.organizacion,
          pais: form.dataset.pais,
          estado: form.dataset.estado,
          ciudad: form.dataset.ciudad
        };
        if (!/^[\x00-\x7F]+$/.test(identity.correo)) {
          throw new Error("El correo debe contener únicamente caracteres ASCII para el CSR.");
        }
        var keyPair = await crypto.subtle.generateKey(
          {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-512"
          },
          true,
          ["sign", "verify"]
        );
        var keyId = createKeyId();
        var csr = await createCsr(identity, keyPair);
        await storeKeyPair(keyId, keyPair);
        form.querySelector('[name="csr"]').value = csr;
        form.querySelector('[name="client_key_id"]').value = keyId;
        HTMLFormElement.prototype.submit.call(form);
      } catch (error) {
        message.textContent = error.message || "No se pudo preparar la solicitud.";
        button.disabled = false;
        button.textContent = originalText;
      }
    });
  }

  function downloadLink(list, label, fileName, content) {
    var item = document.createElement("li");
    var text = document.createElement("strong");
    var link = document.createElement("a");
    var url = URL.createObjectURL(content);
    objectUrls.push(url);
    text.textContent = label;
    link.className = "boton boton-pequeno";
    link.href = url;
    link.download = fileName;
    link.textContent = "Descargar";
    item.appendChild(text);
    item.appendChild(link);
    list.appendChild(item);
  }

  function triggerDownload(fileName, content) {
    var url = URL.createObjectURL(content);
    objectUrls.push(url);
    var link = document.createElement("a");
    link.href = url;
    link.download = fileName;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  function setupAuthorizedDownloads() {
    var form = document.querySelector("form[data-preparar-llaves]");
    if (!form) return;

    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      var button = form.querySelector('button[type="submit"]');
      var message = document.getElementById("pki-descarga-mensaje");
      var list = document.getElementById("pki-archivos-descarga");
      button.disabled = true;
      message.textContent = "Verificando la firma y preparando los archivos…";
      list.replaceChildren();

      try {
        var response = await fetch(form.action, {
          method: "POST",
          body: new FormData(form),
          credentials: "same-origin"
        });
        var contentType = response.headers.get("Content-Type") || "";
        if (!response.ok || contentType.indexOf("application/x-pem-file") === -1) {
          throw new Error("No se pudo verificar que el certificado esté autorizado.");
        }
        var certificate = await response.blob();
        var keyId = document.querySelector("[data-client-key-id]").dataset.clientKeyId;
        var keyPair = await readKeyPair(keyId);

        if (!keyPair) {
          triggerDownload(
            "certificado_solicitud_" + form.dataset.solicitudId + ".pem",
            certificate
          );
          downloadLink(
            list,
            "Certificado autorizado",
            "certificado_solicitud_" + form.dataset.solicitudId + ".pem",
            certificate
          );
          list.hidden = false;
          message.textContent =
            "No se encontró la llave privada local en este navegador. El servidor no puede recuperarla.";
          return;
        }

        var privateKey = new Uint8Array(
          await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)
        );
        var publicKey = new Uint8Array(
          await crypto.subtle.exportKey("spki", keyPair.publicKey)
        );
        downloadLink(
          list,
          "Certificado autorizado",
          "certificado_solicitud_" + form.dataset.solicitudId + ".pem",
          certificate
        );
        downloadLink(
          list,
          "Llave privada (guárdala en lugar seguro)",
          "llave_privada_solicitud_" + form.dataset.solicitudId + ".pem",
          new Blob([pem("PRIVATE KEY", privateKey)], { type: "application/x-pem-file" })
        );
        downloadLink(
          list,
          "Llave pública",
          "llave_publica_solicitud_" + form.dataset.solicitudId + ".pem",
          new Blob([pem("PUBLIC KEY", publicKey)], { type: "application/x-pem-file" })
        );
        triggerDownload(
          "certificado_solicitud_" + form.dataset.solicitudId + ".pem",
          certificate
        );
        triggerDownload(
          "llave_privada_solicitud_" + form.dataset.solicitudId + ".pem",
          new Blob([pem("PRIVATE KEY", privateKey)], { type: "application/x-pem-file" })
        );
        triggerDownload(
          "llave_publica_solicitud_" + form.dataset.solicitudId + ".pem",
          new Blob([pem("PUBLIC KEY", publicKey)], { type: "application/x-pem-file" })
        );
        list.hidden = false;
        message.textContent = "La firma fue confirmada. Ya puedes descargar los tres archivos.";
      } catch (error) {
        message.textContent = error.message || "No se pudieron preparar las descargas.";
      } finally {
        button.disabled = false;
      }
    });
  }

  function cleanupRejectedKey() {
    var request = document.querySelector('[data-estado-solicitud="rechazada"]');
    if (request && request.dataset.clientKeyId) {
      removeKeyPair(request.dataset.clientKeyId).then(function () {
        var message = document.getElementById("pki-descarga-mensaje");
        if (message) message.textContent = "Se eliminó la llave local de esta solicitud rechazada.";
      }).catch(function (error) {
        var message = document.getElementById("pki-descarga-mensaje");
        if (message) {
          message.textContent =
            error.message || "No se pudo eliminar la llave local de la solicitud rechazada.";
        }
      });
    }
  }

  setupCsrForm();
  setupAuthorizedDownloads();
  cleanupRejectedKey();
  var descargaAutomatica = document.querySelector("[data-descarga-automatica]");
  if (descargaAutomatica) {
    var enlaceZip = document.querySelector("#descarga-paquete");
    if (enlaceZip) {
      window.setTimeout(function () {
        enlaceZip.click();
        var mensaje = document.createElement("p");
        mensaje.className = "ayuda";
        mensaje.setAttribute("role", "status");
        mensaje.textContent = "La descarga automática del paquete ZIP comenzó.";
        descargaAutomatica.parentNode.appendChild(mensaje);
      }, 150);
    }
  }
  window.addEventListener("beforeunload", function () {
    objectUrls.forEach(function (url) { URL.revokeObjectURL(url); });
  });
})();
