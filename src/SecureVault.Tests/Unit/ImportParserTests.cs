using FluentAssertions;
using SecureVault.Infrastructure.Services;
using Xunit;

namespace SecureVault.Tests.Unit;

public class ImportParserTests
{
    [Fact]
    public void Csv_ReadsQuotedFields_AndCommonColumnNames()
    {
        var file = ImportParser.Parse("\uFEFFTitle,User Name,Password,Website,Group,Comments,Favorite\r\n" +
            "core-switch,admin,\"p,\"\"w\",https://10.0.0.1,Network/Switches,\"line 1\nline 2\",1\r\n" +
            "bare,, spaced ,,,,\r\n");

        file.Entries.Should().HaveCount(2);
        var first = file.Entries[0];
        (first.Name, first.Username, first.Password, first.Url, first.Notes)
            .Should().Be(("core-switch", "admin", "p,\"w", "https://10.0.0.1", "line 1\nline 2"));
        first.Folder.Should().Equal("Network", "Switches");
        file.Entries[1].Password.Should().Be(" spaced ", "spaces can be part of a password");
        file.Entries[1].Username.Should().BeNull();
        file.Warnings.Should().ContainSingle().Which.Should().Contain("Favorite");
    }

    [Theory]
    [InlineData("a;b\n1;2", "*\"name\" column*")]
    [InlineData("", "*empty*")]
    [InlineData("name,password\nx,\"unclosed", "*could not be read*")]
    [InlineData("<html/>", "*not a KeePass*")]
    [InlineData("<KeePassFile>", "*not valid XML*")]
    [InlineData("<!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><KeePassFile>&a;</KeePassFile>", "*not valid XML*")]
    public void BadFiles_GetAClearMessage(string content, string message)
    {
        var act = () => ImportParser.Parse(content);
        act.Should().Throw<ImportFormatException>().WithMessage(message);
    }

    [Fact]
    public void KeePass_KeepsGroupsAndCustomFields_ButNotHistoryOrTheRecycleBin()
    {
        static string Text(string key, string value) => $"<String><Key>{key}</Key><Value>{value}</Value></String>";
        var file = ImportParser.Parse($"""
            <?xml version="1.0" encoding="utf-8"?>
            <KeePassFile><Meta><RecycleBinUUID>BIN</RecycleBinUUID></Meta><Root><Group><UUID>TOP</UUID><Name>Database</Name>
              <Entry>{Text("Title", "at top")}{Text("Password", "a&amp;b")}</Entry>
              <Group><UUID>NET</UUID><Name>Network</Name>
                <Entry><Tags>core;lab</Tags>{Text("Title", "router")}{Text("UserName", "root")}{Text("Password", "new")}{Text("Notes", "rack 4")}{Text("PIN", "0000")}
                  <Binary><Key>config.txt</Key></Binary>
                  <History><Entry>{Text("Title", "router")}{Text("Password", "old")}</Entry></History>
                </Entry>
              </Group>
              <Group><UUID>BIN</UUID><Name>Recycle Bin</Name><Entry>{Text("Title", "deleted")}{Text("Password", "x")}</Entry></Group>
            </Group></Root></KeePassFile>
            """);

        file.Entries.Select(e => (e.Name, e.Password)).Should().Equal(("at top", "a&b"), ("router", "new"));
        file.Entries[0].Folder.Should().BeEmpty();
        var router = file.Entries[1];
        router.Folder.Should().Equal("Network");
        router.Notes.Should().Be("rack 4\nPIN: 0000");
        router.Tags.Should().Equal("core", "lab");
        file.Warnings.Should().ContainSingle().Which.Should().Contain("1 attached");
    }
}
