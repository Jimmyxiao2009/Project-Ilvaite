// Desktop WinRT API smoke test. No store changes or network requests.
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.Certificates;
using Windows.Security.Cryptography.Core;

public class CertificateTest
{
    public static void Main()
    {
        using (var key = RSA.Create())
        {
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256,
                                                  RSASignaturePadding.Pkcs1);
            var now = DateTimeOffset.UtcNow;
            using (var cert = request.CreateSelfSigned(now.AddHours(-1), now.AddHours(1)))
            using (var sha = SHA256.Create())
            {
                var data = cert.RawData;
                var der = CryptographicBuffer.DecodeFromBase64String(Convert.ToBase64String(data));
                var parsed = new Windows.Security.Cryptography.Certificates.Certificate(der);
                if (!CryptographicBuffer.Compare(der, parsed.GetCertificateBlob()))
                    throw new Exception("Certificate content changed");
                var hash = HashAlgorithmProvider.OpenAlgorithm(HashAlgorithmNames.Sha256);
                var hex = CryptographicBuffer.EncodeToHexString(hash.HashData(der));
                var expected = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
                if (hex.ToUpperInvariant() != expected)
                    throw new Exception("Fingerprint mismatch");
            }
        }
        Console.WriteLine("PASS desktop WinRT certificate parsing and SHA-256");
    }
}
