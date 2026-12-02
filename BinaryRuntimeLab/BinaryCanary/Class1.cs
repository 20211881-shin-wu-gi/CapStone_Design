using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.ComponentModel;

namespace BinaryCanary
{
    // MSI DLL 권한 검증용 클래스
    public static class BinaryCanaryEntry
    {
        private const uint TOKEN_QUERY = 0x0008;

        private enum TOKEN_INFORMATION_CLASS
        {
            TokenUser = 1
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_USER
        {
            public SID_AND_ATTRIBUTES User;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport(
            "advapi32.dll",
            SetLastError = true)]
        private static extern bool OpenProcessToken(
            IntPtr ProcessHandle,
            uint DesiredAccess,
            out IntPtr TokenHandle);

        [DllImport(
            "advapi32.dll",
            SetLastError = true)]
        private static extern bool GetTokenInformation(
            IntPtr TokenHandle,
            TOKEN_INFORMATION_CLASS TokenInformationClass,
            IntPtr TokenInformation,
            uint TokenInformationLength,
            out uint ReturnLength);

        [DllImport(
            "advapi32.dll",
            CharSet = CharSet.Unicode,
            EntryPoint = "ConvertSidToStringSidW",
            SetLastError = true)]
        private static extern bool ConvertSidToStringSid(
            IntPtr Sid,
            out IntPtr StringSid);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr Memory);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr Handle);

        // 현재 프로세스의 실제 사용자 SID 조회
        private static string GetCurrentUserSid()
        {
            IntPtr token = IntPtr.Zero;
            IntPtr buffer = IntPtr.Zero;
            IntPtr sidString = IntPtr.Zero;

            try
            {
                if (!OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY,
                    out token))
                {
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error());
                }

                uint required = 0;

                GetTokenInformation(
                    token,
                    TOKEN_INFORMATION_CLASS.TokenUser,
                    IntPtr.Zero,
                    0,
                    out required);

                if (required == 0)
                {
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error());
                }

                buffer = Marshal.AllocHGlobal((int)required);

                if (!GetTokenInformation(
                    token,
                    TOKEN_INFORMATION_CLASS.TokenUser,
                    buffer,
                    required,
                    out required))
                {
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error());
                }

                TOKEN_USER tokenUser =
                    (TOKEN_USER)Marshal.PtrToStructure(
                        buffer,
                        typeof(TOKEN_USER));

                if (!ConvertSidToStringSid(
                    tokenUser.User.Sid,
                    out sidString))
                {
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error());
                }

                return Marshal.PtrToStringUni(sidString);
            }
            finally
            {
                if (sidString != IntPtr.Zero)
                    LocalFree(sidString);

                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);

                if (token != IntPtr.Zero)
                    CloseHandle(token);
            }
        }

        // DLL 실행 증거 기록
        public static string Run(string evidencePath)
        {
            string assemblyPath =
                Assembly.GetExecutingAssembly().Location;

            string user = Environment.UserName;
            string domain = Environment.UserDomainName;

            // 실제 Windows 토큰 SID로 SYSTEM 여부 판정
            string userSid = GetCurrentUserSid();

            bool isSystem = String.Equals(
                userSid,
                "S-1-5-18",
                StringComparison.OrdinalIgnoreCase);

            byte[] fileBytes = File.ReadAllBytes(assemblyPath);

            string hash;

            using (SHA256 sha = SHA256.Create())
            {
                hash = BitConverter.ToString(
                    sha.ComputeHash(fileBytes)
                ).Replace("-", "");
            }

            string escapedPath =
                assemblyPath.Replace("\\", "\\\\");

            string result =
                "{\n" +
                "  \"Executed\": true,\n" +
                "  \"User\": \"" + user + "\",\n" +
                "  \"Domain\": \"" + domain + "\",\n" +
                "  \"UserSid\": \"" + userSid + "\",\n" +
                "  \"IsSystem\": " +
                    isSystem.ToString().ToLowerInvariant() + ",\n" +
                "  \"ProcessId\": " +
                    System.Diagnostics.Process.GetCurrentProcess().Id + ",\n" +
                "  \"AssemblyPath\": \"" + escapedPath + "\",\n" +
                "  \"AssemblySha256\": \"" + hash + "\",\n" +
                "  \"TimestampUtc\": \"" +
                    DateTime.UtcNow.ToString("O") + "\"\n" +
                "}";

            string directory =
                Path.GetDirectoryName(evidencePath);

            if (!String.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            File.WriteAllText(evidencePath, result);

            return result;
        }
    }
}