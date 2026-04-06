# Docx hidden characters scanner

This tool is for detecting `nbsp` and other common hidden characters in Word `.docx` file.

这个工具用于扫描 `.docx` 文件中的：

- `nbsp`（不换行空格，`U+00A0`）
- 常见隐藏/非常规字符（如零宽空格、软连字符、双向控制字符等）

## Usage

```powershell
python .\scan_docx_hidden_chars.py .\test.docx
```

Example output:

```text
[1] NO-BREAK SPACE (U+00A0) | len=1 | positions=[46]
     context: ...is a line contains nbsp....
                                   ^  <- hidden char
```

## Features

- CLI color support (tested in Powershell)
- Double-byte characters support

## Requirements

- Python 3.9 or newer versions

## License

MIT License
