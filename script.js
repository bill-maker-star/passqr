const video = document.getElementById("video");
const canvas = document.getElementById("canvas");
const btnStart = document.getElementById("btnStart");
const btnStop = document.getElementById("btnStop");
const qrUploadInput = document.getElementById("qrUploadInput");
const scannerOverlay = document.getElementById("scannerOverlay");
const scannerPanel = document.getElementById("scannerPanel");
const generatorPanel = document.getElementById("generatorPanel");
const passwordPanel = document.getElementById("passwordPanel");
const showScannerPanel = document.getElementById("showScannerPanel");
const showGeneratorPanel = document.getElementById("showGeneratorPanel");
const showPasswordPanel = document.getElementById("showPasswordPanel");
const outputMessage = document.getElementById("outputMessage");
const outputData = document.getElementById("outputData");
const textHolder1 = document.getElementById("textHolder1");
const textHolder2 = document.getElementById("textHolder2");
const textHolder3 = document.getElementById("textHolder3");
const scanPassword = document.getElementById("scanPassword");
const copyHolder1 = document.getElementById("copyHolder1");
const copyHolder2 = document.getElementById("copyHolder2");
const copyHolder3 = document.getElementById("copyHolder3");
const toggleHolder3 = document.getElementById("toggleHolder3");

const qrInput = document.getElementById("qrInput");
const generatePassword = document.getElementById("generatePassword");
const btnGenerate = document.getElementById("btnGenerate");
const btnDownloadQr = document.getElementById("btnDownloadQr");
const qrImage = document.getElementById("qrImage");
const passwordLength = document.getElementById("passwordLength");
const passwordLengthValue = document.getElementById("passwordLengthValue");
const btnMakePassword = document.getElementById("btnMakePassword");
const btnCopyPassword = document.getElementById("btnCopyPassword");
const generatedPassword = document.getElementById("generatedPassword");

let scanning = false;
let stream = null;
let scanAnimationFrame = null;
let pendingScannedPayload = "";
let lastScannedPayload = "";
let lastScanTimestamp = 0;
let scannerFeedbackTimeout = null;

const canvasContext = canvas.getContext("2d");
const textHolderDefaults = ["Text Holder 1", "Text Holder 2", "Text Holder 3"];
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const scanCooldownMs = 2500;
const holderValues = [...textHolderDefaults];
let isHolder3Visible = false;

function setStatus(message) {
  outputMessage.textContent = message;
  outputData.textContent = "";
}

function setActivePanel(panelName) {
  const panelMap = {
    scanner: { panel: scannerPanel, button: showScannerPanel },
    generator: { panel: generatorPanel, button: showGeneratorPanel },
    password: { panel: passwordPanel, button: showPasswordPanel },
  };

  Object.entries(panelMap).forEach(([key, value]) => {
    const isActive = key === panelName;
    value.panel.classList.toggle("panelActive", isActive);
    value.button.classList.toggle("switcherButtonActive", isActive);
  });
}

function setScannerFeedback(state, durationMs = 0) {
  scannerOverlay.classList.remove(
    "scannerOverlayIdle",
    "scannerOverlayScanning",
    "scannerOverlaySuccess",
    "scannerOverlayError"
  );

  const classMap = {
    idle: "scannerOverlayIdle",
    scanning: "scannerOverlayScanning",
    success: "scannerOverlaySuccess",
    error: "scannerOverlayError",
  };

  scannerOverlay.classList.add(classMap[state] || "scannerOverlayIdle");

  if (scannerFeedbackTimeout) {
    clearTimeout(scannerFeedbackTimeout);
    scannerFeedbackTimeout = null;
  }

  if (durationMs > 0) {
    scannerFeedbackTimeout = setTimeout(() => {
      setScannerFeedback(scanning ? "scanning" : "idle");
    }, durationMs);
  }
}

function getMaskedText(value) {
  return value ? "*".repeat(Math.max(value.length, 8)) : textHolderDefaults[2];
}

function renderTextHolders() {
  textHolder1.textContent = holderValues[0];
  textHolder2.textContent = holderValues[1];
  textHolder3.textContent = isHolder3Visible ? holderValues[2] : getMaskedText(holderValues[2]);
  toggleHolder3.textContent = isHolder3Visible ? "Hide" : "Show";
  toggleHolder3.setAttribute("aria-label", isHolder3Visible ? "Hide password" : "Show password");
}

function updateTextHolders(scannedText) {
  const parts = scannedText.trim().split(/\s+/).filter(Boolean);
  const nextValues = [
    parts[0] || textHolderDefaults[0],
    parts[1] || textHolderDefaults[1],
    parts.length > 2 ? parts.slice(2).join(" ") : textHolderDefaults[2],
  ];

  holderValues[0] = nextValues[0];
  holderValues[1] = nextValues[1];
  holderValues[2] = nextValues[2];
  isHolder3Visible = false;
  renderTextHolders();
}

function resetTextHolders() {
  holderValues[0] = textHolderDefaults[0];
  holderValues[1] = textHolderDefaults[1];
  holderValues[2] = textHolderDefaults[2];
  isHolder3Visible = false;
  renderTextHolders();
}

function arrayBufferToBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function base64ToUint8Array(value) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function deriveKey(password, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 250000,
      hash: "SHA-256",
    },
    keyMaterial,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptText(plainText, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
    },
    key,
    encoder.encode(plainText)
  );

  return JSON.stringify({
    v: 1,
    alg: "AES-GCM",
    kdf: "PBKDF2",
    i: 250000,
    s: arrayBufferToBase64(salt),
    iv: arrayBufferToBase64(iv),
    d: arrayBufferToBase64(encrypted),
  });
}

async function decryptText(payload, password) {
  const parsed = JSON.parse(payload);

  if (
    !parsed ||
    parsed.v !== 1 ||
    parsed.alg !== "AES-GCM" ||
    parsed.kdf !== "PBKDF2" ||
    !parsed.s ||
    !parsed.iv ||
    !parsed.d
  ) {
    throw new Error("Unsupported QR payload.");
  }

  const salt = base64ToUint8Array(parsed.s);
  const iv = base64ToUint8Array(parsed.iv);
  const data = base64ToUint8Array(parsed.d);
  const key = await deriveKey(password, salt);
  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
    },
    key,
    data
  );

  return decoder.decode(decrypted);
}

async function tryDecryptScannedPayload() {
  if (!pendingScannedPayload) return;

  const password = scanPassword.value.trim();
  if (!password) {
    setStatus("QR detected. Enter password to decrypt.");
    setScannerFeedback("error", 2200);
    return;
  }

  try {
    const decryptedText = await decryptText(pendingScannedPayload, password);
    updateTextHolders(decryptedText);
    pendingScannedPayload = "";
    setStatus("QR decrypted successfully. Scanner is still active.");
    setScannerFeedback("success", 2200);
  } catch (error) {
    console.error(error);
    resetTextHolders();
    setStatus("Wrong password or invalid encrypted QR.");
    setScannerFeedback("error", 2200);
  }
}

async function handleQrPayload(payload) {
  const now = Date.now();
  const isDuplicateScan = payload === lastScannedPayload && now - lastScanTimestamp < scanCooldownMs;

  if (isDuplicateScan) return;

  lastScannedPayload = payload;
  lastScanTimestamp = now;
  pendingScannedPayload = payload;
  setStatus("QR detected. Trying to decrypt...");
  await tryDecryptScannedPayload();
}

async function startCamera() {
  if (scanning) return;

  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment" },
      audio: false,
    });

    video.srcObject = stream;
    await video.play();

    btnStart.disabled = true;
    btnStop.disabled = false;
    setStatus("Scanning for encrypted QR...");
    setScannerFeedback("scanning");

    scanning = true;
    scanLoop();
  } catch (err) {
    console.error(err);
    setStatus(
      "Camera access denied or unavailable. Use a secure context (https:// or localhost)."
    );
  }
}

function stopCamera() {
  scanning = false;
  btnStart.disabled = false;
  btnStop.disabled = true;
  setScannerFeedback("idle");

  if (scanAnimationFrame) {
    cancelAnimationFrame(scanAnimationFrame);
    scanAnimationFrame = null;
  }

  if (stream) {
    stream.getTracks().forEach((track) => track.stop());
    stream = null;
  }
}

function scanLoop() {
  if (!scanning) return;

  if (video.readyState === video.HAVE_ENOUGH_DATA) {
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvasContext.drawImage(video, 0, 0, canvas.width, canvas.height);

    const imageData = canvasContext.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "dontInvert",
    });

    if (code) {
      handleQrPayload(code.data);
    }
  }

  scanAnimationFrame = requestAnimationFrame(scanLoop);
}

function loadImageFromFile(file) {
  return new Promise((resolve, reject) => {
    const objectUrl = URL.createObjectURL(file);
    const image = new Image();

    image.onload = () => {
      URL.revokeObjectURL(objectUrl);
      resolve(image);
    };

    image.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error("Image load failed."));
    };

    image.src = objectUrl;
  });
}

async function handleQrUpload(event) {
  const [file] = event.target.files || [];
  if (!file) return;

  try {
    const image = await loadImageFromFile(file);
    canvas.width = image.naturalWidth || image.width;
    canvas.height = image.naturalHeight || image.height;
    canvasContext.drawImage(image, 0, 0, canvas.width, canvas.height);

    const imageData = canvasContext.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "attemptBoth",
    });

    if (!code) {
      setStatus("No QR code found in the uploaded image.");
      setScannerFeedback("error", 2200);
      return;
    }

    setScannerFeedback("scanning");
    await handleQrPayload(code.data);
  } catch (error) {
    console.error(error);
    setStatus("Uploaded image could not be processed.");
    setScannerFeedback("error", 2200);
  } finally {
    event.target.value = "";
  }
}

function generateQrWithApi(value) {
  const encoded = encodeURIComponent(value);
  qrImage.src = `https://api.qrserver.com/v1/create-qr-code/?size=260x260&data=${encoded}`;
  qrImage.alt = "Generated encrypted QR code";
  btnDownloadQr.disabled = false;
}

function updatePasswordLengthLabel() {
  passwordLengthValue.textContent = passwordLength.value;
}

function getRandomChar(source) {
  const randomIndex = crypto.getRandomValues(new Uint32Array(1))[0] % source.length;
  return source[randomIndex];
}

function shuffleCharacters(characters) {
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const randomIndex = crypto.getRandomValues(new Uint32Array(1))[0] % (index + 1);
    [characters[index], characters[randomIndex]] = [characters[randomIndex], characters[index]];
  }
  return characters;
}

function generateStrongPassword() {
  const totalLength = Number(passwordLength.value);
  const upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const lowerChars = "abcdefghijklmnopqrstuvwxyz";
  const numberChars = "0123456789";
  const symbolChars = "!@#$%^&*()-_=+[]{};:,.?/|~";
  const charGroups = [upperChars, lowerChars, numberChars, symbolChars];
  const generatedChars = [];

  for (let index = 0; index < totalLength; index += 1) {
    const currentGroup = charGroups[index % charGroups.length];
    generatedChars.push(getRandomChar(currentGroup));
  }

  const password = shuffleCharacters(generatedChars).join("");
  generatedPassword.textContent = password;
  btnCopyPassword.disabled = false;
}

async function generateQr() {
  const value = qrInput.value.trim();
  const password = generatePassword.value.trim();

  if (!value || !password) {
    qrImage.removeAttribute("src");
    qrImage.alt = "No QR generated";
    btnDownloadQr.disabled = true;
    setStatus("Enter text and password before generating QR.");
    return;
  }

  try {
    const encryptedPayload = await encryptText(value, password);

    if (window.QRCode && typeof QRCode.toDataURL === "function") {
      QRCode.toDataURL(encryptedPayload, { width: 260, margin: 2 }, (error, url) => {
        if (error) {
          console.error("Local QR generation failed, using API fallback:", error);
          generateQrWithApi(encryptedPayload);
          return;
        }

        qrImage.src = url;
        qrImage.alt = "Generated encrypted QR code";
        btnDownloadQr.disabled = false;
      });
    } else {
      generateQrWithApi(encryptedPayload);
    }

    setStatus("Encrypted QR generated successfully.");
  } catch (error) {
    console.error(error);
    qrImage.removeAttribute("src");
    qrImage.alt = "No QR generated";
    btnDownloadQr.disabled = true;
    setStatus("Encryption failed. Try again.");
  }
}

function downloadQrImage() {
  if (!qrImage.src) {
    setStatus("Generate QR before downloading.");
    return;
  }

  const link = document.createElement("a");
  link.href = qrImage.src;
  link.download = "encrypted-qr.png";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

async function copyHolderText(value, button) {
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = "Copied";
    setTimeout(() => {
      button.textContent = "Copy";
    }, 1200);
  } catch (error) {
    console.error(error);
    setStatus("Copy failed. Clipboard permission may be blocked.");
  }
}

btnStart.addEventListener("click", startCamera);
btnStop.addEventListener("click", stopCamera);
btnGenerate.addEventListener("click", generateQr);
btnDownloadQr.addEventListener("click", downloadQrImage);
qrUploadInput.addEventListener("change", handleQrUpload);
showScannerPanel.addEventListener("click", () => setActivePanel("scanner"));
showGeneratorPanel.addEventListener("click", () => setActivePanel("generator"));
showPasswordPanel.addEventListener("click", () => setActivePanel("password"));
passwordLength.addEventListener("input", updatePasswordLengthLabel);
btnMakePassword.addEventListener("click", generateStrongPassword);
btnCopyPassword.addEventListener("click", async () => {
  const password = generatedPassword.textContent.trim();
  if (!password || password === "Your generated password will appear here.") return;
  try {
    await navigator.clipboard.writeText(password);
    btnCopyPassword.textContent = "Copied";
    setTimeout(() => {
      btnCopyPassword.textContent = "Copy Password";
    }, 1200);
  } catch (error) {
    console.error(error);
    generatedPassword.textContent = "Copy failed. Clipboard permission may be blocked.";
  }
});

toggleHolder3.addEventListener("click", () => {
  isHolder3Visible = !isHolder3Visible;
  renderTextHolders();
});

copyHolder1.addEventListener("click", () => copyHolderText(holderValues[0], copyHolder1));
copyHolder2.addEventListener("click", () => copyHolderText(holderValues[1], copyHolder2));
copyHolder3.addEventListener("click", () => copyHolderText(holderValues[2], copyHolder3));

qrInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    generateQr();
  }
});

generatePassword.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    generateQr();
  }
});

scanPassword.addEventListener("input", () => {
  tryDecryptScannedPayload();
});

scanPassword.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    tryDecryptScannedPayload();
  }
});

window.addEventListener("beforeunload", () => {
  if (stream) {
    stream.getTracks().forEach((track) => track.stop());
  }
});

renderTextHolders();
setActivePanel("scanner");
setScannerFeedback("idle");
updatePasswordLengthLabel();
