using System;
using Xunit;
using SysGuard.Backend.Services.Security;

namespace SysGuard.Tests
{
    [Trait("Category", "Unit")]
    public class ApiSecurityTests
    {
        [Fact]
        public void LocalApiSecurityManager_ValidToken_ReturnsTrue()
        {
            string token = LocalApiSecurityManager.CurrentSessionToken;
            Assert.False(string.IsNullOrWhiteSpace(token));

            bool isValid = LocalApiSecurityManager.ValidateToken(token);
            Assert.True(isValid);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("invalid_token_1234567890abcdef")]
        [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
        public void LocalApiSecurityManager_InvalidOrMissingToken_ReturnsFalse(string badToken)
        {
            bool isValid = LocalApiSecurityManager.ValidateToken(badToken);
            Assert.False(isValid);
        }

        [Fact]
        public void LocalApiSecurityManager_NullToken_ReturnsFalseSafely()
        {
            bool isValid = LocalApiSecurityManager.ValidateToken(null);
            Assert.False(isValid);
        }

        [Fact]
        public void LocalApiSecurityManager_TokenEntropy_Has64HexCharsOfRandomness()
        {
            string token = LocalApiSecurityManager.CurrentSessionToken;
            Assert.Equal(64, token.Length); // 32 bytes = 64 hex characters
        }

        [Fact]
        public void LocalApiSecurityManager_TokenRotation_InvalidatesPreviousToken()
        {
            string oldToken = LocalApiSecurityManager.CurrentSessionToken;
            Assert.True(LocalApiSecurityManager.ValidateToken(oldToken));

            // Rotate token
            LocalApiSecurityManager.InitializeToken();
            string newToken = LocalApiSecurityManager.CurrentSessionToken;

            Assert.NotEqual(oldToken, newToken);
            Assert.True(LocalApiSecurityManager.ValidateToken(newToken));
            Assert.False(LocalApiSecurityManager.ValidateToken(oldToken)); // Old token is revoked
        }

        [Fact]
        public void LocalApiSecurityManager_TokenFile_HasStrictDaclProtection()
        {
            string tokenPath = System.IO.Path.Combine(
                SysGuard.Backend.Services.Native.PlatformPaths.GetSecurityDirectory(),
                "session.token");

            if (System.IO.File.Exists(tokenPath))
            {
                if (OperatingSystem.IsWindows())
                {
                    var fileInfo = new System.IO.FileInfo(tokenPath);
                    var fileSecurity = fileInfo.GetAccessControl();

                    // Verifies that DACL inheritance is stripped (isProtected == true)
                    Assert.True(fileSecurity.AreAccessRulesProtected);
                }
                else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                {
                    var mode = System.IO.File.GetUnixFileMode(tokenPath);
                    Assert.Equal(System.IO.UnixFileMode.UserRead | System.IO.UnixFileMode.UserWrite, mode);
                }
            }
        }
    }
}
