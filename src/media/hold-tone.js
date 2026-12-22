'use strict';

// A short, original instrumental waiting melody generated as 8 kHz mono PCM for Yemot.
function makeHoldWav() {
  const rate = 8000;
  const noteSeconds = 0.5;
  const notes = [523.25, 587.33, 659.25, 783.99, 659.25, 587.33, 523.25, 392.0, 440.0, 523.25, 587.33, 659.25, 587.33, 523.25, 440.0, 392.0];
  const frames = Math.round(rate * noteSeconds * notes.length);
  const dataBytes = frames * 2;
  const wav = Buffer.alloc(44 + dataBytes);
  wav.write('RIFF', 0);
  wav.writeUInt32LE(36 + dataBytes, 4);
  wav.write('WAVE', 8);
  wav.write('fmt ', 12);
  wav.writeUInt32LE(16, 16);
  wav.writeUInt16LE(1, 20);
  wav.writeUInt16LE(1, 22);
  wav.writeUInt32LE(rate, 24);
  wav.writeUInt32LE(rate * 2, 28);
  wav.writeUInt16LE(2, 32);
  wav.writeUInt16LE(16, 34);
  wav.write('data', 36);
  wav.writeUInt32LE(dataBytes, 40);

  for (let i = 0; i < frames; i++) {
    const noteIndex = Math.floor(i / (rate * noteSeconds));
    const local = (i % (rate * noteSeconds)) / rate;
    const f = notes[noteIndex];
    const envelope = Math.min(1, local * 10, (noteSeconds - local) * 4);
    const t = i / rate;
    const melody = Math.sin(2 * Math.PI * f * t) * 0.13;
    const overtone = Math.sin(2 * Math.PI * f * 2 * t) * 0.025;
    const bass = Math.sin(2 * Math.PI * (f / 2) * t) * 0.055;
    const sample = Math.max(-1, Math.min(1, (melody + overtone + bass) * envelope));
    wav.writeInt16LE(Math.round(sample * 32767), 44 + i * 2);
  }
  return wav;
}

module.exports = { makeHoldWav };
