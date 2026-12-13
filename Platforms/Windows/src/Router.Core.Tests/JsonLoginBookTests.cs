using Router.Core.Logins;

namespace Router.Core.Tests;

public sealed class JsonLoginBookTests : IDisposable
{
    private readonly string folder = Directory.CreateTempSubdirectory("router-logins-").FullName;

    private string File => Path.Combine(folder, "nested", "logins.json");

    public void Dispose() => Directory.Delete(folder, recursive: true);

    [Fact]
    public void Remembers_one_login_per_scope_across_instances()
    {
        var first = new LoginScope("a", "pin", "otp");
        var second = new LoginScope("a", "other-pin", "otp");
        new JsonLoginBook(File).Remember(first, "ivanov");
        new JsonLoginBook(File).Remember(second, "petrov");
        new JsonLoginBook(File).Remember(first, "sidorov");

        var book = new JsonLoginBook(File);
        Assert.Equal("sidorov", book.Find(first));
        Assert.Equal("petrov", book.Find(second));
        Assert.Null(book.Find(new LoginScope("b", "pin", "otp")));
    }

    [Fact]
    public void A_damaged_file_reads_as_empty_and_is_replaced()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(File)!);
        System.IO.File.WriteAllText(File, "{broken");
        var book = new JsonLoginBook(File);
        var scope = new LoginScope("a", "pin", "otp");

        Assert.Null(book.Find(scope));
        book.Remember(scope, "ivanov");
        Assert.Equal("ivanov", new JsonLoginBook(File).Find(scope));
        Assert.False(System.IO.File.Exists(File + ".tmp"));
    }
}
