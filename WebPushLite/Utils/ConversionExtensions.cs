using System;

namespace WebPushLite.Utils;

internal static class ConversionExtensions
{
    /// <summary>
    /// Decodes base64url (RFC 4648 section 5), with or without padding.
    /// Standard base64 is accepted too, since some clients send it.
    /// </summary>
    /// <exception cref="FormatException">The input is not valid base64/base64url.</exception>
    public static byte[] DecodeFromBase64Url(this string value)
    {
        var base64 = value.Trim().TrimEnd('=').Replace('-', '+').Replace('_', '/');

        switch (base64.Length % 4)
        {
            case 1: throw new FormatException("Invalid base64url length.");
            case 2: base64 += "=="; break;
            case 3: base64 += "="; break;
        }

        return Convert.FromBase64String(base64);
    }

    /// <summary>
    /// Decodes a required base64url argument, reporting a missing or malformed value
    /// as an <see cref="ArgumentException"/> for <paramref name="paramName"/>.
    /// </summary>
    /// <param name="description">How the value is named in error messages, e.g. "Public key".</param>
    public static byte[] DecodeBase64UrlArgument(this string? value, string paramName, string description)
    {
        if (string.IsNullOrEmpty(value))
            throw new ArgumentException($"{description} is required.", paramName);

        try
        {
            return value!.DecodeFromBase64Url();
        }
        catch (FormatException e)
        {
            throw new ArgumentException($"{description} is not valid base64url.", paramName, e);
        }
    }

    public static string EncodeToBase64Url(this byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
