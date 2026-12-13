using System.Text;
using System.Text.Json;
using Router.Core.Protocol;

namespace Router.Core.Tests;

public class EngineProtocolTests
{
    private static EngineMessage? Parse(string line) => EngineProtocol.Parse(Encoding.UTF8.GetBytes(line));

    [Fact]
    public void Reads_a_stage_with_its_fields()
    {
        var message = Assert.IsType<StageMessage>(Parse("""{"stage":"failed","code":"SSL_SESSION_REFUSED","server_code":17,"errno":null}"""));

        Assert.Equal("failed", message.Stage);
        Assert.Equal("SSL_SESSION_REFUSED", message.Text("code"));
        Assert.Equal(17, message.Integer("server_code"));
        Assert.Null(message.Integer("errno"));
        Assert.Null(message.Text("server_code"));
    }

    [Theory]
    [InlineData("username", RequestKind.Username)]
    [InlineData("secret", RequestKind.Secret)]
    [InlineData("challenge", RequestKind.Challenge)]
    [InlineData("trust", RequestKind.Trust)]
    [InlineData("gateway_fingerprint", RequestKind.GatewayFingerprint)]
    [InlineData("switch_official", RequestKind.SwitchOfficial)]
    [InlineData("check_official_gui", RequestKind.CheckOfficialGui)]
    [InlineData("close_official_gui", RequestKind.CloseOfficialGui)]
    [InlineData("browser", RequestKind.Browser)]
    [InlineData("something_new", RequestKind.Unknown)]
    public void Maps_every_request_kind(string name, RequestKind kind)
    {
        var request = Assert.IsType<EngineRequest>(Parse($$"""{"request":"{{name}}","prompt":"Логин","check_port":false}"""));

        Assert.Equal(kind, request.Kind);
        Assert.Equal(name, request.Name);
        Assert.Equal("Логин", request.Prompt);
        Assert.False(request.Flag("check_port"));
    }

    [Fact]
    public void Reads_python_ascii_escapes()
    {
        var request = Assert.IsType<EngineRequest>(Parse("""{"request": "secret", "prompt": "\u041a\u043e\u0434"}"""));

        Assert.Equal("Код", request.Prompt);
    }

    [Fact]
    public void Recognizes_identity_and_transport_events()
    {
        Assert.Equal("ivanov", Assert.IsType<IdentityMessage>(Parse("""{"identity":"ivanov","site":"s"}""")).Identity);
        Assert.Equal("retry", Assert.IsType<TransportEventMessage>(Parse("""{"transport_event":"retry","attempt":2}""")).Name);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[1,2]")]
    [InlineData("\"text\"")]
    [InlineData("{\"other\":1}")]
    [InlineData("{\"stage\":5}")]
    [InlineData("{\"identity\":null}")]
    public void Skips_what_is_not_a_message(string line)
    {
        Assert.Null(Parse(line));
    }

    [Fact]
    public void Message_text_never_contains_the_body()
    {
        var request = Parse("""{"request":"secret","prompt":"password:"}""")!;

        Assert.Equal("EngineRequest", request.ToString());
    }

    [Fact]
    public void Encodes_an_answer_as_one_json_string_line()
    {
        var line = EngineProtocol.EncodeReply("па\"ро\\ль\n<x>");

        Assert.Equal((byte)'\n', line[^1]);
        Assert.DoesNotContain((byte)'\n', line[..^1]);
        Assert.Equal("па\"ро\\ль\n<x>", JsonSerializer.Deserialize<string>(line.AsSpan(0, line.Length - 1)));
    }

    [Fact]
    public void Refuses_an_answer_the_engine_would_cut()
    {
        Assert.Equal(EngineProtocol.MaxReplyBytes, EngineProtocol.EncodeReply(new string('a', EngineProtocol.MaxReplyBytes - 3)).Length);

        var error = Assert.Throws<ProtocolException>(() => EngineProtocol.EncodeReply(new string('a', EngineProtocol.MaxReplyBytes - 2)));
        Assert.Equal("REPLY_TOO_LONG", error.Code);
    }

    [Fact]
    public void Refuses_broken_text()
    {
        Assert.Equal("REPLY_NOT_TEXT", Assert.Throws<ProtocolException>(() => EngineProtocol.EncodeReply("\ud800")).Code);
    }
}
