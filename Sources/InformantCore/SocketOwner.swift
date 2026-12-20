/// Whether the process behind a pid is still the one that made a socket.
public enum SocketOwner: Equatable, Sendable {
    /// The same process, running the same program.
    case same
    /// Gone, or the pid now belongs to another process.
    case gone
    /// The same process, but now running another program.
    case changedProgram

    /// `creatorID` and `creatorProgram` are what NetworkStatistics recorded when the socket was
    /// made: the process's unique id (never reused) and its program's UUID. Zero or empty means
    /// unknown, and unknown never counts against the process. `nowID` and `nowProgram` are the
    /// same for the pid today; nil if the process has exited.
    public static func check(
        creatorID: UInt64, creatorProgram: [UInt8], nowID: UInt64?, nowProgram: [UInt8]
    ) -> SocketOwner {
        guard let now = nowID else { return .gone }
        if creatorID != 0, now != 0, creatorID != now { return .gone }
        let known = { (u: [UInt8]) in u.count == 16 && u.contains { $0 != 0 } }
        if known(creatorProgram), known(nowProgram), creatorProgram != nowProgram { return .changedProgram }
        return .same
    }
}
