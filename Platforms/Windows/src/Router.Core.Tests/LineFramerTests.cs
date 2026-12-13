using System.Text;
using Router.Core.Protocol;

namespace Router.Core.Tests;

public class LineFramerTests
{
    [Fact]
    public void Joins_partial_chunks_and_drops_carriage_return()
    {
        var framer = new LineFramer();

        Assert.Empty(framer.Push("{\"stage\":"u8));
        var lines = framer.Push("\"a\"}\r\n{\"stage\":\"b\"}\n{\"st"u8);

        Assert.Equal(["{\"stage\":\"a\"}", "{\"stage\":\"b\"}"], lines.Select(Encoding.UTF8.GetString));
        Assert.Equal(["{\"stage\":\"x\"}"], framer.Push("age\":\"x\"}\n"u8).Select(Encoding.UTF8.GetString));
    }

    [Fact]
    public void Keeps_empty_lines_for_the_parser_to_skip()
    {
        Assert.Equal(2, new LineFramer().Push("\n\r\n"u8).Count);
    }

    [Fact]
    public void Refuses_a_line_over_the_limit()
    {
        var framer = new LineFramer(limit: 8);
        framer.Push("1234"u8);

        var error = Assert.Throws<ProtocolException>(() => framer.Push("56789"u8));
        Assert.Equal("ENGINE_OUTPUT_TOO_LONG", error.Code);
    }

    [Fact]
    public void A_line_at_the_limit_is_accepted()
    {
        Assert.Single(new LineFramer(limit: 4).Push("abcd\n"u8));
    }
}
