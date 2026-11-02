using System;
using System.Runtime.InteropServices;
using System.Text;

namespace MSIRiskAnalyzer;

public static class MsiIdentityReader
{
    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiOpenDatabaseW")]
    private static extern uint MsiOpenDatabase(
        string path, IntPtr persist, out IntPtr database);

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiDatabaseOpenViewW")]
    private static extern uint MsiDatabaseOpenView(
        IntPtr database, string query, out IntPtr view);

    [DllImport("msi.dll")]
    private static extern uint MsiViewExecute(
        IntPtr view, IntPtr record);

    [DllImport("msi.dll")]
    private static extern uint MsiViewFetch(
        IntPtr view, out IntPtr record);

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiRecordGetStringW")]
    private static extern uint MsiRecordGetString(
        IntPtr record, uint field,
        StringBuilder value, ref uint size);

    [DllImport("msi.dll")]
    private static extern uint MsiCloseHandle(IntPtr handle);

    public static string GetProductCode(string msiPath)
    {
        uint status = MsiOpenDatabase(
            msiPath, IntPtr.Zero, out IntPtr database);

        if (status != 0)
            throw new Exception($"MSI 열기 실패: {status}");

        try
        {
            status = MsiDatabaseOpenView(
                database,
                "SELECT `Value` FROM `Property` WHERE `Property`='ProductCode'",
                out IntPtr view);

            if (status != 0)
                throw new Exception($"Property 조회 실패: {status}");

            try
            {
                status = MsiViewExecute(view, IntPtr.Zero);

                if (status != 0)
                    throw new Exception($"쿼리 실행 실패: {status}");

                status = MsiViewFetch(view, out IntPtr record);

                if (status == 259)
                    return "";

                if (status != 0)
                    throw new Exception($"ProductCode 조회 실패: {status}");

                try
                {
                    uint size = 64;
                    var buffer = new StringBuilder((int)size + 1);

                    status = MsiRecordGetString(
                        record, 1, buffer, ref size);

                    if (status != 0)
                        throw new Exception($"문자열 읽기 실패: {status}");

                    return buffer.ToString();
                }
                finally
                {
                    MsiCloseHandle(record);
                }
            }
            finally
            {
                MsiCloseHandle(view);
            }
        }
        finally
        {
            MsiCloseHandle(database);
        }
    }
}
