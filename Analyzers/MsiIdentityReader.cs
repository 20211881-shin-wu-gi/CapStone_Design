using System;

namespace MSIRiskAnalyzer;

// MSI 제품 식별 정보 조회
public static class MsiIdentityReader
{
    // MSI ProductCode 조회
    public static string GetProductCode(string msiPath)
    {
        IntPtr database =
            MsiDatabaseReader.OpenDatabase(msiPath);

        try
        {
            return MsiDatabaseReader.ReadProperty(
                database, "ProductCode") ?? "";
        }
        finally
        {
            MsiDatabaseReader.CloseDatabase(database);
        }
    }
}
