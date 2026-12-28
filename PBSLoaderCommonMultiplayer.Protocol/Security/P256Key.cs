using System;
using System.Formats.Asn1;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PBSLoaderCommonMultiplayer.Protocol.Security
{
    /// <summary>
    /// ECDSA P-256. No Windows (e no Wine/Proton) usa a bcrypt.dll direto: o .NET 6 faria isso pela ncrypt.dll, que no
    /// Wine não cria, não importa e não exporta essas chaves (0x80090029). Fora do Windows, segue com o ECDsa do .NET.
    /// O arquivo de chave continua em PKCS#8 e as assinaturas em r||s de 64 bytes.
    /// </summary>
    sealed class P256Key : IDisposable
    {
        const int Coordinate = 32;
        const int PublicMagic = 0x31534345;  // BCRYPT_ECDSA_PUBLIC_P256_MAGIC  ("ECS1")
        const int PrivateMagic = 0x32534345; // BCRYPT_ECDSA_PRIVATE_P256_MAGIC ("ECS2")
        const int InvalidSignature = unchecked((int)0xC000A000);
        const string PublicBlob = "ECCPUBLICBLOB";
        const string PrivateBlob = "ECCPRIVATEBLOB";
        const string EcPublicKeyOid = "1.2.840.10045.2.1";
        const string Prime256v1Oid = "1.2.840.10045.3.1.7";

        static readonly object AlgorithmGate = new object();
        static IntPtr _algorithm;

        readonly ECDsa? _managed;
        IntPtr _handle;

        P256Key(ECDsa managed) => _managed = managed;
        P256Key(IntPtr handle) => _handle = handle;

        public static P256Key Generate()
        {
            if (!OperatingSystem.IsWindows()) return new P256Key(ECDsa.Create(ECCurve.NamedCurves.nistP256));

            Check(BCryptGenerateKeyPair(Algorithm(), out IntPtr handle, 256, 0));
            int status = BCryptFinalizeKeyPair(handle, 0);
            if (status != 0) BCryptDestroyKey(handle);
            Check(status);
            return new P256Key(handle);
        }

        /// <summary>Chave privada PKCS#8 inteira; <see cref="CryptographicException"/> se não for ECDSA P-256.</summary>
        public static P256Key ImportPkcs8(ReadOnlySpan<byte> pkcs8)
        {
            if (!OperatingSystem.IsWindows())
            {
                ECDsa ecdsa = ECDsa.Create();
                try
                {
                    ecdsa.ImportPkcs8PrivateKey(pkcs8, out int read);
                    if (read != pkcs8.Length || ecdsa.KeySize != 256) throw new CryptographicException("não é ECDSA P-256");
                    return new P256Key(ecdsa);
                }
                catch
                {
                    ecdsa.Dispose();
                    throw;
                }
            }

            byte[] copy = pkcs8.ToArray();
            byte[]? blob = null;
            try
            {
                blob = PrivateBlobFromPkcs8(copy);
                return new P256Key(Import(PrivateBlob, blob));
            }
            catch (AsnContentException e)
            {
                throw new CryptographicException(e.Message, e);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
                if (blob != null) CryptographicOperations.ZeroMemory(blob);
            }
        }

        public byte[] ExportPkcs8()
        {
            if (_managed != null) return _managed.ExportPkcs8PrivateKey();

            byte[] blob = Export(PrivateBlob); // cabeçalho de 8 bytes, X, Y, D
            try
            {
                if (blob.Length != 8 + 3 * Coordinate) throw new CryptographicException("chave privada com tamanho inesperado");
                var point = new byte[1 + 2 * Coordinate];
                point[0] = 4; // ponto sem compressão
                Buffer.BlockCopy(blob, 8, point, 1, 2 * Coordinate);

                var inner = new AsnWriter(AsnEncodingRules.DER);
                using (inner.PushSequence())
                {
                    inner.WriteInteger(1);
                    inner.WriteOctetString(blob.AsSpan(8 + 2 * Coordinate, Coordinate));
                    using (inner.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                        inner.WriteBitString(point);
                }

                var outer = new AsnWriter(AsnEncodingRules.DER);
                using (outer.PushSequence())
                {
                    outer.WriteInteger(0);
                    using (outer.PushSequence())
                    {
                        outer.WriteObjectIdentifier(EcPublicKeyOid);
                        outer.WriteObjectIdentifier(Prime256v1Oid);
                    }
                    byte[] ecPrivateKey = inner.Encode();
                    outer.WriteOctetString(ecPrivateKey);
                    CryptographicOperations.ZeroMemory(ecPrivateKey);
                }
                return outer.Encode();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }
        }

        /// <summary>X e Y, 32 bytes cada.</summary>
        public byte[] ExportPublicKey()
        {
            var raw = new byte[2 * Coordinate];
            if (_managed != null)
            {
                ECParameters p = _managed.ExportParameters(includePrivateParameters: false);
                if (p.Q.X == null || p.Q.Y == null || p.Q.X.Length > Coordinate || p.Q.Y.Length > Coordinate)
                    throw new InvalidDataException("chave pública fora de P-256");
                Buffer.BlockCopy(p.Q.X, 0, raw, Coordinate - p.Q.X.Length, p.Q.X.Length);
                Buffer.BlockCopy(p.Q.Y, 0, raw, raw.Length - p.Q.Y.Length, p.Q.Y.Length);
                return raw;
            }

            byte[] blob = Export(PublicBlob);
            if (blob.Length != 8 + 2 * Coordinate) throw new InvalidDataException("chave pública fora de P-256");
            Buffer.BlockCopy(blob, 8, raw, 0, raw.Length);
            return raw;
        }

        /// <summary>SHA-256 + ECDSA, assinatura r||s.</summary>
        public byte[] SignData(byte[] data)
        {
            if (_managed != null)
                return _managed.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

            if (_handle == IntPtr.Zero) throw new ObjectDisposedException(nameof(P256Key));
            byte[] hash = SHA256.HashData(data);
            var signature = new byte[2 * Coordinate];
            Check(BCryptSignHash(_handle, IntPtr.Zero, hash, hash.Length, signature, signature.Length, out int written, 0));
            if (written != signature.Length) throw new CryptographicException("assinatura com tamanho inesperado");
            return signature;
        }

        public static bool VerifyData(ReadOnlySpan<byte> publicKey, byte[] data, ReadOnlySpan<byte> signature)
        {
            if (publicKey.Length != 2 * Coordinate || signature.Length != 2 * Coordinate) return false;
            if (!OperatingSystem.IsWindows())
            {
                var parameters = new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint
                    {
                        X = publicKey.Slice(0, Coordinate).ToArray(),
                        Y = publicKey.Slice(Coordinate, Coordinate).ToArray(),
                    },
                };
                using ECDsa verifier = ECDsa.Create(parameters);
                return verifier.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            var blob = new byte[8 + 2 * Coordinate];
            BitConverter.TryWriteBytes(blob.AsSpan(0), PublicMagic);
            BitConverter.TryWriteBytes(blob.AsSpan(4), Coordinate);
            publicKey.CopyTo(blob.AsSpan(8));
            IntPtr key = Import(PublicBlob, blob);
            try
            {
                byte[] hash = SHA256.HashData(data);
                byte[] sig = signature.ToArray();
                int status = BCryptVerifySignature(key, IntPtr.Zero, hash, hash.Length, sig, sig.Length, 0);
                if (status == InvalidSignature) return false;
                Check(status);
                return true;
            }
            finally
            {
                BCryptDestroyKey(key);
            }
        }

        public void Dispose()
        {
            _managed?.Dispose();
            if (_handle != IntPtr.Zero) BCryptDestroyKey(_handle);
            _handle = IntPtr.Zero;
        }

        static byte[] PrivateBlobFromPkcs8(byte[] pkcs8)
        {
            var file = new AsnReader(pkcs8, AsnEncodingRules.BER);
            AsnReader info = file.ReadSequence();
            file.ThrowIfNotEmpty();
            if (!info.TryReadInt32(out int version) || version != 0) throw Invalid();
            AsnReader algorithm = info.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != EcPublicKeyOid || algorithm.ReadObjectIdentifier() != Prime256v1Oid) throw Invalid();

            var keyReader = new AsnReader(info.ReadOctetString(), AsnEncodingRules.BER);
            AsnReader key = keyReader.ReadSequence();
            keyReader.ThrowIfNotEmpty();
            if (!key.TryReadInt32(out int keyVersion) || keyVersion != 1) throw Invalid();
            byte[] d = key.ReadOctetString();
            try
            {
                if (d.Length != Coordinate) throw Invalid();
                var curveTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
                if (key.HasData && key.PeekTag().HasSameClassAndValue(curveTag)) key.ReadEncodedValue();
                AsnReader wrapper = key.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
                byte[] point = wrapper.ReadBitString(out _);
                if (point.Length != 1 + 2 * Coordinate || point[0] != 4) throw Invalid();

                var blob = new byte[8 + 3 * Coordinate];
                BitConverter.TryWriteBytes(blob.AsSpan(0), PrivateMagic);
                BitConverter.TryWriteBytes(blob.AsSpan(4), Coordinate);
                Buffer.BlockCopy(point, 1, blob, 8, 2 * Coordinate);
                Buffer.BlockCopy(d, 0, blob, 8 + 2 * Coordinate, Coordinate);
                return blob;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(d);
            }

            static CryptographicException Invalid() => new CryptographicException("não é uma chave privada ECDSA P-256");
        }

        static IntPtr Algorithm()
        {
            lock (AlgorithmGate)
            {
                if (_algorithm == IntPtr.Zero)
                    Check(BCryptOpenAlgorithmProvider(out _algorithm, "ECDSA_P256", null, 0));
                return _algorithm;
            }
        }

        static IntPtr Import(string type, byte[] blob)
        {
            Check(BCryptImportKeyPair(Algorithm(), IntPtr.Zero, type, out IntPtr key, blob, blob.Length, 0));
            return key;
        }

        byte[] Export(string type)
        {
            if (_handle == IntPtr.Zero) throw new ObjectDisposedException(nameof(P256Key));
            Check(BCryptExportKey(_handle, IntPtr.Zero, type, null, 0, out int size, 0));
            var blob = new byte[size];
            Check(BCryptExportKey(_handle, IntPtr.Zero, type, blob, blob.Length, out size, 0));
            return blob;
        }

        static void Check(int status)
        {
            if (status != 0) throw new CryptographicException($"bcrypt falhou: 0x{status:X8}");
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptOpenAlgorithmProvider(out IntPtr algorithm, string id, string? implementation, int flags);

        [DllImport("bcrypt.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptGenerateKeyPair(IntPtr algorithm, out IntPtr key, int bits, int flags);

        [DllImport("bcrypt.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptFinalizeKeyPair(IntPtr key, int flags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptImportKeyPair(IntPtr algorithm, IntPtr importKey, string type, out IntPtr key, byte[] input, int length, int flags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptExportKey(IntPtr key, IntPtr exportKey, string type, byte[]? output, int length, out int written, int flags);

        [DllImport("bcrypt.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptSignHash(IntPtr key, IntPtr padding, byte[] hash, int hashLength, byte[] signature, int signatureLength, out int written, int flags);

        [DllImport("bcrypt.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptVerifySignature(IntPtr key, IntPtr padding, byte[] hash, int hashLength, byte[] signature, int signatureLength, int flags);

        [DllImport("bcrypt.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int BCryptDestroyKey(IntPtr key);
    }
}
