using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using Router.Core.Logins;
using Router.Core.Passwords;

namespace Router.Windows;

/// <summary>
/// Work passwords in the Windows Credential Manager of the current user, the counterpart
/// of the macOS Keychain. Windows encrypts them with the user's logon secret (DPAPI).
/// The "rejected" marks live in HKCU, as UserDefaults on macOS.
/// </summary>
public sealed partial class CredentialManagerPasswords : IPasswordStore
{
    private const string TargetPrefix = "Corporate VPN Router/";
    private const string RejectedKey = @"Software\Corporate VPN Router\RejectedPasswords";
    private const uint GenericCredential = 1;
    private const uint PersistLocalMachine = 2;
    private const int MaxBlob = 5 * 512;
    private const int NotFound = 1168;

    public SavedPassword? Read(LoginScope scope, string user)
    {
        if (!CredReadW(Target(scope, user), GenericCredential, 0, out var handle))
        {
            return null;
        }

        try
        {
            var credential = Marshal.PtrToStructure<Credential>(handle);
            if (credential.CredentialBlobSize is 0 or > MaxBlob)
            {
                return null;
            }

            var blob = new byte[credential.CredentialBlobSize];
            Marshal.Copy(credential.CredentialBlob, blob, 0, blob.Length);
            try
            {
                return JsonSerializer.Deserialize(blob, PasswordJson.Default.SavedPassword);
            }
            catch (JsonException)
            {
                return null;
            }
            finally
            {
                Array.Clear(blob);
            }
        }
        finally
        {
            CredFree(handle);
        }
    }

    public bool Save(LoginScope scope, string user, SavedPassword password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var blob = JsonSerializer.SerializeToUtf8Bytes(password, PasswordJson.Default.SavedPassword);
        if (blob.Length > MaxBlob)
        {
            Array.Clear(blob);
            return false;
        }

        var target = Marshal.StringToHGlobalUni(Target(scope, user));
        var userName = Marshal.StringToHGlobalUni(user);
        var data = Marshal.AllocHGlobal(blob.Length);
        try
        {
            Marshal.Copy(blob, 0, data, blob.Length);
            var credential = new Credential
            {
                Type = GenericCredential,
                TargetName = target,
                UserName = userName,
                CredentialBlob = data,
                CredentialBlobSize = (uint)blob.Length,
                Persist = PersistLocalMachine,
            };
            return CredWriteW(in credential, 0);
        }
        finally
        {
            Array.Clear(blob);
            unsafe
            {
                new Span<byte>((void*)data, blob.Length).Clear();
            }

            Marshal.FreeHGlobal(data);
            Marshal.FreeHGlobal(userName);
            Marshal.FreeHGlobal(target);
        }
    }

    public bool Remove(LoginScope scope, string user) =>
        CredDeleteW(Target(scope, user), GenericCredential, 0) || Marshal.GetLastPInvokeError() == NotFound;

    public bool IsBlocked(LoginScope scope, string user)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RejectedKey);
        return key?.GetValue(PasswordKey.For(scope, user)) is int and not 0;
    }

    public void SetBlocked(LoginScope scope, string user, bool blocked)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RejectedKey);
            if (blocked)
            {
                key.SetValue(PasswordKey.For(scope, user), 1, RegistryValueKind.DWord);
            }
            else
            {
                key.DeleteValue(PasswordKey.For(scope, user), throwOnMissingValue: false);
            }
        }
        catch (Exception error) when (error is UnauthorizedAccessException or IOException or Win32Exception)
        {
            // A missing mark only means the password is offered once more; it is removed anyway.
        }
    }

    private static string Target(LoginScope scope, string user) => TargetPrefix + PasswordKey.For(scope, user);

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        public uint Flags;
        public uint Type;
        public nint TargetName;
        public nint Comment;
        public long LastWritten;
        public uint CredentialBlobSize;
        public nint CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public nint Attributes;
        public nint TargetAlias;
        public nint UserName;
    }

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredReadW(string target, uint type, uint flags, out nint credential);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredWriteW(in Credential credential, uint flags);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredDeleteW(string target, uint type, uint flags);

    [LibraryImport("advapi32.dll")]
    private static partial void CredFree(nint buffer);
}
