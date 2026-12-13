# Native UI installation and rendering recovery

## Why Daybreak uses a dedicated GUI runtime

The managed Codex Python runtime can bundle a Tk build that lacks LibXft. Tk
still opens, but CustomTkinter text, corners, switches, and shapes can look
jagged, blocky, or like classic Tk widgets. A second failure mode occurs when
CustomTkinter cannot write its bundled shape font because the desktop account's
home directory is read-only.

Daybreak addresses both problems:

- `main.py` re-executes desktop modes through `.venv-gui/bin/python`.
- `app.py` chooses a writable GUI home and creates `~/.fonts` before importing
  CustomTkinter.
- If the font renderer still reports `circle_shapes`, Daybreak selects the
  cleaner polygon renderer.
- CLI scans remain on the regular `.venv` and do not pay GUI startup costs.

Always launch `main.py`. Do not run an old `app.py` entry point directly.

## Debian/Ubuntu installation

Install or repair the system Tk/X11 font stack:

```sh
sudo apt update
sudo apt install --reinstall python3-tk tk8.6 libxft2 fontconfig fonts-dejavu-core
sudo apt install python3-venv libxrender1 libfreetype6
```

Create the two environments from the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

/usr/bin/python3 -m venv .venv-gui
.venv-gui/bin/python -m pip install --upgrade pip
.venv-gui/bin/python -m pip install -r requirements.txt
```

If Debian marks the system Python as externally managed, the venv commands are
still the correct path; do not install application packages globally.

## Launch and verify

```sh
.venv/bin/python main.py --studio
```

`main.py` detects desktop mode and re-executes itself using `.venv-gui`. To
confirm the GUI runtime directly:

```sh
.venv-gui/bin/python -c "import tkinter, customtkinter; print(tkinter.TkVersion, customtkinter.__version__)"
```

Expected visual characteristics include antialiased text, smooth rounded
buttons, intact mint/blue accents, no white classic-Tk fallback panels, and
legible fonts at the desktop's scaling factor.

## Managed cloud desktop

The application may use these ignored runtime directories:

```text
/workspace/.daybreak-gui-home
/workspace/.daybreak-runtime
```

`DAYBREAK_GUI_HOME` overrides the writable GUI home. `DAYBREAK_DATA_DIR`
overrides the encrypted data directory. Keep the same data directory across
launches so the GUI and headless checks see the same vault.

The remote desktop compositor can add slight blur from scaling. Compare widget
geometry and antialiasing at 100% scaling before diagnosing a Tk failure.

## Rendering checklist

1. Close all legacy Daybreak windows.
2. Verify the command is `python main.py --studio`.
3. Verify `.venv-gui/bin/python` resolves to the system Python with Tk 8.6.
4. Reinstall the Tk/Xft/font packages above.
5. Confirm `/workspace/.daybreak-gui-home/.fonts` is writable.
6. Remove no runtime data while diagnosing rendering.
7. Restart the app, then compare against the gallery in the main README.
8. Run `python main.py --studio --self-test` after the visual check.

Do not solve a rendering problem by merging two independently running GUIs.
Daybreak has one unified studio; multiple windows usually mean a legacy process
or entry point is still running.
