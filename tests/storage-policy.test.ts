import assert from "node:assert/strict";
import { chooseSaveStrategy, OPFS_PICKER_THRESHOLD_BYTES } from "../src/storage-policy";

assert.equal(
  chooseSaveStrategy({ size: 1024, hasSavePicker: true, savePickerEnabled: false, hasOpfs: true }),
  "opfs",
  "default PC save should use OPFS so Chrome shows Downloads bubble",
);
assert.equal(
  chooseSaveStrategy({ size: 1024, hasSavePicker: true, savePickerEnabled: true, hasOpfs: true }),
  "picker",
  "explicit opt-in should use Save File Picker",
);
assert.equal(
  chooseSaveStrategy({
    size: OPFS_PICKER_THRESHOLD_BYTES + 1,
    hasSavePicker: true,
    savePickerEnabled: false,
    hasOpfs: true,
  }),
  "picker",
  "files > 2 GB should auto-use Save File Picker",
);
assert.equal(
  chooseSaveStrategy({ size: 1024, hasSavePicker: false, savePickerEnabled: false, hasOpfs: true }),
  "opfs",
);
assert.equal(
  chooseSaveStrategy({ size: 1024, hasSavePicker: false, savePickerEnabled: false, hasOpfs: false }),
  "memory",
);
console.log("PASS storage-policy: all 5 save strategy cases.");
