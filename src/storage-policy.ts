export const OPFS_PICKER_THRESHOLD_BYTES = 2 * 1024 * 1024 * 1024;

export type SaveStrategy = "picker" | "opfs" | "memory";

export function chooseSaveStrategy(opts: {
  size: number;
  hasSavePicker: boolean;
  savePickerEnabled: boolean;
  hasOpfs: boolean;
}): SaveStrategy {
  // Default to OPFS -> browser Downloads so files appear in Chrome's Downloads bubble on PC too.
  // Use Save File Picker only above 2 GB or when explicitly opted in via Settings.
  if (opts.hasSavePicker && (opts.savePickerEnabled || opts.size > OPFS_PICKER_THRESHOLD_BYTES)) {
    return "picker";
  }
  if (opts.hasOpfs) return "opfs";
  return "memory";
}
