package id.nikko.rasplab.ui

/**
 * Parser for the single string the native core hands across JNI.
 *
 * Wire format (see rl_probe.h / rl_serialize):
 *   record  := id US name US verdict US bit US gating US micros US detail
 *   records separated by RS
 *   trailer := "\u0001" US evidenceHex US gateHex
 */
object NativeReport {

    private const val US = '\u001f'
    private const val RS = '\u001e'

    data class Parsed(
        val probes: List<ProbeResult>,
        val evidence: ULong,
        val gate: ULong,
    )

    fun parse(blob: String): Parsed {
        if (blob.isEmpty()) return Parsed(emptyList(), 0uL, 0uL)
        val probes = ArrayList<ProbeResult>()
        var evidence = 0uL
        var gate = 0uL
        for (rec in blob.split(RS)) {
            if (rec.isEmpty()) continue
            val f = rec.split(US)
            if (f.isNotEmpty() && f[0] == "\u0001") {
                evidence = f.getOrNull(1)?.toULongOrNull(16) ?: 0uL
                gate = f.getOrNull(2)?.toULongOrNull(16) ?: 0uL
                continue
            }
            if (f.size < 7) continue
            probes.add(
                ProbeResult(
                    id = f[0],
                    name = f[1],
                    verdict = when (f[2].toIntOrNull() ?: 0) {
                        1 -> Verdict.DETECTED
                        2 -> Verdict.ERROR
                        3 -> Verdict.INFO
                        else -> Verdict.CLEAN
                    },
                    detail = f[6],
                    bit = f[3].toIntOrNull() ?: -1,
                    micros = f[5].toLongOrNull() ?: 0L,
                )
            )
        }
        return Parsed(probes, evidence, gate)
    }
}
