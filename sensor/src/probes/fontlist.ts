/** Fixed font probe list (Windows / macOS / Linux / Android / iOS families). Changing it changes fonts.h. */
export const FONT_LIST: string[] = [
  // Windows
  "Segoe UI", "Calibri", "Cambria", "Consolas", "Tahoma", "Verdana", "Trebuchet MS", "Arial", "Times New Roman",
  "Courier New", "Georgia", "Impact", "Comic Sans MS", "Lucida Console", "Segoe UI Emoji", "Microsoft YaHei",
  // macOS / iOS
  "Helvetica Neue", "Helvetica", "Menlo", "Monaco", "Lucida Grande", "Avenir", "Avenir Next", "Optima", "Gill Sans",
  "Futura", "Apple Color Emoji", "PingFang SC", "Palatino", "Geneva",
  // Linux
  "DejaVu Sans", "DejaVu Sans Mono", "Liberation Sans", "Liberation Serif", "Ubuntu", "Cantarell", "Noto Sans",
  "Noto Color Emoji", "FreeSans", "Droid Sans",
  // Android
  "Roboto", "Roboto Mono", "Noto Sans CJK JP", "Droid Serif", "Samsung Sans", "Google Sans",
];
