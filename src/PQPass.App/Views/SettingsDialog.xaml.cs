using System.Reflection;
using Microsoft.UI.Xaml.Controls;
using PQPass.App.Settings;

namespace PQPass.App.Views;

/// <summary>Settings dialog. It edits a copy and returns new settings only when the user presses "Сохранить".</summary>
public sealed partial class SettingsDialog : ContentDialog
{
    private readonly AppSettings _original;

    public SettingsDialog(AppSettings current)
    {
        InitializeComponent();
        _original = current.Clone();

        Select(BufferBox, current.BufferTimeoutSeconds, value => $"{value} сек (из файла настроек)");
        Select(AutoLockBox, current.AutoLockTimeoutMinutes, value => $"{value} мин (из файла настроек)");

        Version? version = Assembly.GetEntryAssembly()?.GetName().Version;
        VersionText.Text = $"PQPass v{version?.ToString(3) ?? "?"} (dev)";
    }

    /// <summary>The chosen settings. Set only when the user pressed "Сохранить".</summary>
    public AppSettings? Result { get; private set; }

    // Zero and negative values mean "never" and share the "Никогда" item. A value that is not in the list
    // (the file was edited by hand) gets its own item, so opening and saving the dialog does not change it.
    private static void Select(ComboBox box, int value, Func<int, string> customLabel)
    {
        int normalized = value > 0 ? value : 0;
        foreach (object item in box.Items)
        {
            if (item is ComboBoxItem comboItem && ParseTag(comboItem) == normalized)
            {
                box.SelectedItem = comboItem;
                return;
            }
        }

        var custom = new ComboBoxItem { Content = customLabel(normalized), Tag = normalized.ToString() };
        box.Items.Insert(0, custom);
        box.SelectedItem = custom;
    }

    private static int ParseTag(ComboBoxItem item) => int.Parse((string)item.Tag, System.Globalization.CultureInfo.InvariantCulture);

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        AppSettings result = _original.Clone();
        result.BufferTimeoutSeconds = ParseTag((ComboBoxItem)BufferBox.SelectedItem);
        result.AutoLockTimeoutMinutes = ParseTag((ComboBoxItem)AutoLockBox.SelectedItem);
        Result = result;
    }
}
