using System.Security.Cryptography;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using PQPass.Core.Vault;

namespace PQPass.App.Views;

/// <summary>Dialog for creating or editing one vault entry. It never changes the entry it was given.</summary>
public sealed partial class EditEntryDialog : ContentDialog
{
    private const int GeneratedPasswordLength = 20;
    private const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";

    private readonly string _id;

    /// <param name="existing">The entry to edit, or null to create a new one.</param>
    public EditEntryDialog(VaultEntry? existing)
    {
        InitializeComponent();
        _id = existing?.Id ?? Guid.NewGuid().ToString();
        if (existing is not null)
        {
            Title = "Редактирование записи";
            TitleBox.Text = existing.Title;
            UsernameBox.Text = existing.Username;
            PasswordField.Password = existing.Password;
            UrlBox.Text = existing.Url;
            NotesBox.Text = existing.Notes;
        }
        else
        {
            Title = "Новая запись";
        }

        IsPrimaryButtonEnabled = !string.IsNullOrWhiteSpace(TitleBox.Text);
    }

    /// <summary>The entry built from the fields. Set only when the user pressed "Сохранить".</summary>
    public VaultEntry? Result { get; private set; }

    private void OnTitleChanged(object sender, TextChangedEventArgs e)
    {
        IsPrimaryButtonEnabled = !string.IsNullOrWhiteSpace(TitleBox.Text);
    }

    private void OnShowClick(object sender, RoutedEventArgs e)
    {
        PasswordField.PasswordRevealMode = ShowToggle.IsChecked == true
            ? PasswordRevealMode.Visible
            : PasswordRevealMode.Hidden;
    }

    private void OnGenerateClick(object sender, RoutedEventArgs e)
    {
        PasswordField.Password = new string(RandomNumberGenerator.GetItems<char>(PasswordAlphabet, GeneratedPasswordLength));
    }

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        Result = new VaultEntry
        {
            Id = _id,
            Title = TitleBox.Text.Trim(),
            Username = UsernameBox.Text,
            Password = PasswordField.Password,
            Url = UrlBox.Text,
            Notes = NotesBox.Text,
        };
    }
}
