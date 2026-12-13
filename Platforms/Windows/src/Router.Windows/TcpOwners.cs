using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Router.Windows;

/// <summary>Which processes listen on a TCP port, from GetExtendedTcpTable.</summary>
internal static partial class TcpOwners
{
    private const int InterNetwork = 2;
    private const int InterNetworkV6 = 23;
    private const int OwnerPidListener = 3;
    private const uint InsufficientBuffer = 122;

    /// <summary>Throws when the table cannot be read, so callers never mistake an error for "nobody".</summary>
    public static IEnumerable<int> Listening(int port) =>
        Rows(InterNetwork, rowSize: 24, portOffset: 8, pidOffset: 20, port)
            .Concat(Rows(InterNetworkV6, rowSize: 56, portOffset: 20, pidOffset: 52, port));

    private static List<int> Rows(int family, int rowSize, int portOffset, int pidOffset, int port)
    {
        var size = 0;
        var status = GetExtendedTcpTable(0, ref size, false, family, OwnerPidListener, 0);
        if (status != InsufficientBuffer && status != 0)
        {
            throw new InvalidOperationException("TCP_TABLE_UNAVAILABLE");
        }

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, family, OwnerPidListener, 0) != 0)
            {
                throw new InvalidOperationException("TCP_TABLE_UNAVAILABLE");
            }

            var table = new byte[size];
            Marshal.Copy(buffer, table, 0, size);
            var count = BinaryPrimitives.ReadInt32LittleEndian(table);
            var owners = new List<int>();
            for (var row = 0; row < count; row++)
            {
                var start = 4 + (row * rowSize);
                // The port is in network order in the low two bytes of a DWORD.
                if (BinaryPrimitives.ReadUInt16BigEndian(table.AsSpan(start + portOffset)) == port)
                {
                    owners.Add(BinaryPrimitives.ReadInt32LittleEndian(table.AsSpan(start + pidOffset)));
                }
            }

            return owners;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedTcpTable(nint table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);
}
