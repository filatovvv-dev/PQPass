using Xunit;

namespace PQPass.Core.Tests;

/// <summary>Verifies that the test infrastructure is wired up.</summary>
public class SmokeTests
{
    [Fact]
    public void Sanity() => Assert.True(true);
}
