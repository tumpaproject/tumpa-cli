// Windows Forms pinentry for the Assuan commands used by tcli and tclig.
using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

internal static class TumpaPinentry
{
    // StreamReader consumes an optional UTF-8 preamble from PowerShell's
    // redirected stdin. GetBytes still returns only the encoded secret.
    private static readonly UTF8Encoding Utf8 = new UTF8Encoding(true, true);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetWindowTextW(IntPtr hwnd, [Out] char[] text, int capacity);

    private static byte[] ReadSecret(TextBox field)
    {
        // Avoid TextBox.Text, which would leave an immutable copy on the managed heap.
        char[] chars = new char[field.TextLength + 1];
        try {
            int count = GetWindowTextW(field.Handle, chars, chars.Length);
            return Utf8.GetBytes(chars, 0, count);
        } finally {
            Array.Clear(chars, 0, chars.Length);
        }
    }

    private static byte[] Prompt(string description, string label)
    {
        using (var form = new Form()) {
            form.Text = "Tumpa";
            form.Font = SystemFonts.MessageBoxFont;
            form.AutoSize = true;
            form.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            form.FormBorderStyle = FormBorderStyle.FixedDialog;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.MaximizeBox = form.MinimizeBox = false;

            var layout = new TableLayoutPanel {
                ColumnCount = 1, AutoSize = true, Padding = new Padding(12), Dock = DockStyle.Fill
            };
            form.Controls.Add(layout);
            layout.Controls.Add(new Label {
                Text = description, UseMnemonic = false, AutoSize = true, MaximumSize = new Size(420, 0)
            });
            layout.Controls.Add(new Label { Text = label, UseMnemonic = false, AutoSize = true });
            var field = new TextBox {
                AccessibleName = label, UseSystemPasswordChar = true, Width = 360, Dock = DockStyle.Fill
            };
            layout.Controls.Add(field);
            var buttons = new FlowLayoutPanel { AutoSize = true, Anchor = AnchorStyles.Right };
            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
            buttons.Controls.AddRange(new Control[] { ok, cancel });
            layout.Controls.Add(buttons);
            form.AcceptButton = ok;
            form.CancelButton = cancel;
            form.Shown += delegate { field.Focus(); };
            byte[] secret = null;
            form.FormClosing += delegate {
                if (form.DialogResult == DialogResult.OK)
                    secret = ReadSecret(field);
                field.Clear();
                field.ClearUndo();
            };
            form.ShowDialog();
            return secret;
        }
    }

    private static void SendSecret(Stream output, byte[] secret)
    {
        // Keep each data line within the Assuan 1000-byte limit, including escapes.
        byte[] frame = new byte[1000];
        const string hex = "0123456789ABCDEF";
        try {
            int pos = 0;
            do {
                frame[0] = (byte)'D';
                frame[1] = (byte)' ';
                int used = 2;
                while (pos < secret.Length && used + 3 < frame.Length) {
                    byte b = secret[pos++];
                    if (b < 32 || b >= 127 || b == '%') {
                        frame[used++] = (byte)'%';
                        frame[used++] = (byte)hex[b >> 4];
                        frame[used++] = (byte)hex[b & 15];
                    } else {
                        frame[used++] = b;
                    }
                }
                frame[used++] = 10;
                output.Write(frame, 0, used);
            } while (pos < secret.Length);
        } finally {
            Array.Clear(frame, 0, frame.Length);
            Array.Clear(secret, 0, secret.Length);
        }
    }

    private static void Reply(Stream output, string message)
    {
        byte[] line = Encoding.ASCII.GetBytes(message + "\n");
        output.Write(line, 0, line.Length);
        output.Flush();
    }

    [STAThread]
    private static int Main()
    {
        if (!Console.IsInputRedirected || !Console.IsOutputRedirected)
            return 1;
        try {
            using (var input = new StreamReader(Console.OpenStandardInput(), Utf8, false))
            using (var output = Console.OpenStandardOutput()) {
                string description = "", prompt = "Passphrase";
                Reply(output, "OK Tumpa pinentry ready");
                string line;
                while ((line = input.ReadLine()) != null) {
                    int space = line.IndexOf(' ');
                    string command = space < 0 ? line : line.Substring(0, space);
                    string arg = space < 0 ? "" : line.Substring(space + 1);
                    switch (command) {
                        case "SETDESC": description = Uri.UnescapeDataString(arg); break;
                        case "SETPROMPT": prompt = Uri.UnescapeDataString(arg); break;
                        case "SETKEYINFO": break; // Tumpa's agent owns caching.
                        case "GETPIN":
                            if (!Environment.UserInteractive) {
                                Reply(output, "ERR 1 Interactive desktop unavailable");
                                continue;
                            }
                            Application.EnableVisualStyles();
                            byte[] secret = Prompt(description, prompt);
                            if (secret == null) {
                                Reply(output, "ERR 83886179 Operation cancelled");
                                continue;
                            }
                            SendSecret(output, secret);
                            break;
                        case "BYE": Reply(output, "OK"); return 0;
                        default: Reply(output, "ERR 275 Unknown command"); continue;
                    }
                    Reply(output, "OK");
                }
            }
            return 0;
        } catch (Exception) {
            // A broken pipe or failed dialog must never display or log protocol data.
            return 1;
        }
    }
}
