@file:Suppress("DEPRECATION")

package id.nikko.rasplab.ui

import android.animation.ValueAnimator
import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

/** Outcome of a single detector. */
enum class Verdict { CLEAN, DETECTED, ERROR, INFO }

/**
 * One detector result.
 *
 * @param id      short stable identifier, used in write-ups and Frida scripts
 * @param name    human readable probe name
 * @param verdict CLEAN = nothing found, DETECTED = instrumentation found
 * @param detail  evidence string shown in the UI
 * @param bit     evidence bit index this probe owns (mirrors the native bitmap)
 */
data class ProbeResult(
    val id: String,
    val name: String,
    val verdict: Verdict,
    val detail: String = "",
    val bit: Int = -1,
    val micros: Long = 0L,
)

// ---------------------------------------------------------------------------
// design tokens
// ---------------------------------------------------------------------------
private object C {
    const val BG       = 0xFF07090E.toInt()
    const val SURFACE  = 0xFF0D1118.toInt()
    const val RAISED   = 0xFF121823.toInt()
    const val LINE     = 0xFF1A2130.toInt()
    const val LINE_SOFT= 0xFF131926.toInt()
    const val TEXT     = 0xFFEAEEF7.toInt()
    const val TEXT_2   = 0xFF9AA5BD.toInt()
    const val DIM      = 0xFF5D6880.toInt()
    const val ACCENT   = 0xFF7C5CFF.toInt()
    const val ACCENT_2 = 0xFF00D1FF.toInt()
    const val OK       = 0xFF2EE6A8.toInt()
    const val BAD      = 0xFFFF4D6D.toInt()
    const val WARN     = 0xFFFFB224.toInt()
    const val INFO     = 0xFF38BDF8.toInt()
}

private fun Verdict.tint(): Int = when (this) {
    Verdict.CLEAN -> C.OK
    Verdict.DETECTED -> C.BAD
    Verdict.ERROR -> C.WARN
    Verdict.INFO -> C.INFO
}

private fun Verdict.tag(): String = when (this) {
    Verdict.CLEAN -> "PASS"
    Verdict.DETECTED -> "HIT"
    Verdict.ERROR -> "ERR"
    Verdict.INFO -> "INFO"
}

/**
 * Shared chrome for every lab app. Subclasses only provide the probes.
 *
 * Deliberately *not* shipped as a library module: the sources are compiled into
 * each APK separately so there is no single cross-app Java choke point to hook.
 */
abstract class LabActivity : Activity() {

    private val TAG = "RASPLAB"


    abstract val labId: String
    abstract val labTitle: String
    abstract val labSubtitle: String
    abstract val labLayer: String

    /** Runs on a background thread. */
    abstract fun runProbes(): List<ProbeResult>

    /**
     * Returns the flag, or an explanation of why it cannot be produced.
     * Default implementation is a pure-Java gate (trivially hookable on purpose).
     */
    open fun revealFlag(results: List<ProbeResult>): String {
        val dirty = results.filter { it.verdict == Verdict.DETECTED }
        return if (dirty.isEmpty()) "RASPLAB{${labId}_java_gate_passed}"
        else "LOCKED · ${dirty.size} detector(s) firing → " + dirty.joinToString(" ") { it.id }
    }

    /** Extra one-line notes rendered in the header. */
    open fun labNotes(): List<String> = emptyList()

    /**
     * Optional third button, for apps whose protection is a REACTION rather
     * than a report. Those apps are unusable as teaching material if they kill
     * themselves on sight, so they start disarmed: you read the screen, see
     * which vector each detector would fire, then arm it and watch it happen.
     *
     * Returns (glyph, label) or null for no button.
     */
    open fun labAction(): Pair<String, String>? = null

    /** Invoked when the third button is pressed. Returns the new button label. */
    open fun onLabAction(): String = ""

    /** Tint for the third button. */
    open fun labActionTint(): Int = 0xFFFF4D6D.toInt()

    // ---- view refs ----
    private lateinit var listHost: LinearLayout
    private lateinit var statusDot: View
    private lateinit var statusWord: TextView
    private lateinit var statusCount: TextView
    private lateinit var meterPass: View
    private lateinit var meterFail: View
    private lateinit var meterErr: View
    private lateinit var meterEmpty: View
    private lateinit var metaLine: TextView
    private lateinit var flagBox: LinearLayout
    private lateinit var flagText: TextView
    private lateinit var scanBtn: TextView

    private val pool = Executors.newSingleThreadExecutor()

    /**
     * The flag runs on its own thread. App 11 re-scans every two seconds and a
     * scan costs ~3s, so a single executor would queue the reveal behind
     * several scans and it would look like the button does nothing.
     */
    private val flagPool = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private var lastResults: List<ProbeResult> = emptyList()
    private var pulse: ValueAnimator? = null
    private var bottomInset = 0

    // ---- helpers ----
    private fun dp(v: Number): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics
    ).toInt()

    private fun mono(bold: Boolean = false): Typeface =
        if (Build.VERSION.SDK_INT >= 28)
            Typeface.create(Typeface.MONOSPACE, if (bold) 600 else 400, false)
        else Typeface.create(Typeface.MONOSPACE, if (bold) Typeface.BOLD else Typeface.NORMAL)

    private fun sans(weight: Int): Typeface =
        if (Build.VERSION.SDK_INT >= 28) Typeface.create(Typeface.SANS_SERIF, weight, false)
        else Typeface.create(Typeface.SANS_SERIF, if (weight >= 600) Typeface.BOLD else Typeface.NORMAL)

    private fun rect(fill: Int, radius: Number = 0, stroke: Int = 0, strokeW: Number = 1,
                     dash: Float = 0f): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = dp(radius).toFloat()
        setColor(fill)
        if (stroke != 0) {
            if (dash > 0f) setStroke(dp(strokeW), stroke, dp(dash).toFloat(), dp(3).toFloat())
            else setStroke(dp(strokeW), stroke)
        }
    }

    private fun dot(color: Int, size: Number): View = View(this).apply {
        background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(color) }
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size))
    }

    private fun tv(
        text: CharSequence, size: Float, color: Int,
        tf: Typeface = sans(400), spacing: Float = 0f, caps: Boolean = false,
    ): TextView = TextView(this).apply {
        setText(if (caps) text.toString().uppercase() else text)
        // DIP, not SP: the lab is a measuring instrument, its layout must not
        // reflow when the device font scale changes.
        setTextSize(TypedValue.COMPLEX_UNIT_DIP, size)
        setTextColor(color)
        typeface = tf
        if (spacing != 0f) letterSpacing = spacing
        includeFontPadding = false
    }

    private fun pressable(v: View, onClick: () -> Unit) {
        v.isClickable = true
        v.setOnTouchListener { view, ev ->
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> view.alpha = 0.55f
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> view.alpha = 1f
            }
            false
        }
        v.setOnClickListener { onClick() }
    }

    private fun hairline(color: Int = C.LINE_SOFT): View = View(this).apply {
        setBackgroundColor(color)
        layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, 1)
    }

    /** ghost button: hairline border, transparent fill, tinted glyph + label */
    private fun ghostButton(glyph: String, label: String, tint: Int, onClick: () -> Unit): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            background = rect(0x00000000, 9, 0xFF222B3C.toInt(), 1)
            setPadding(dp(12), dp(11), dp(12), dp(11))
        }
        row.addView(tv(glyph, 11f, tint, mono(true)))
        row.addView(tv(label, 11.5f, C.TEXT, sans(600), spacing = 0.02f).also {
            (it.layoutParams as? ViewGroup.MarginLayoutParams)?.leftMargin = dp(7)
            it.setPadding(dp(7), 0, 0, 0)
        })
        pressable(row, onClick)
        return row
    }

    // =======================================================================
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.decorView.setBackgroundColor(C.BG)
        if (Build.VERSION.SDK_INT >= 21) {
            window.statusBarColor = C.BG
            window.navigationBarColor = C.BG
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(C.BG)
        }

        // ---- 2dp brand gradient hairline across the very top ---------------
        root.addView(View(this).apply {
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(C.ACCENT, C.ACCENT_2, C.OK)
            )
        }, LinearLayout.LayoutParams(MATCH_PARENT, dp(2)))

        val pad = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), 0)
        }

        // ---- header --------------------------------------------------------
        val idRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        idRow.addView(tv("RASP·LAB", 10f, C.DIM, mono(true), spacing = 0.16f))
        idRow.addView(tv("  /  ", 10f, 0xFF2A3346.toInt(), mono()))
        idRow.addView(tv(labId, 10f, C.ACCENT, mono(true), spacing = 0.16f, caps = true))
        idRow.addView(View(this), LinearLayout.LayoutParams(0, 1, 1f))
        idRow.addView(tv(labLayer, 9f, C.TEXT_2, mono(), spacing = 0.1f, caps = true).apply {
            background = rect(0x00000000, 4, C.LINE, 1)
            setPadding(dp(7), dp(4), dp(7), dp(4))
        })
        pad.addView(idRow)

        pad.addView(tv(labTitle, 24f, C.TEXT, sans(700), spacing = -0.015f).apply {
            setPadding(0, dp(9), 0, 0)
        })
        pad.addView(tv(labSubtitle, 11.5f, C.TEXT_2, sans(400)).apply {
            setPadding(0, dp(6), 0, 0)
            setLineSpacing(dp(3).toFloat(), 1f)
        })

        if (labNotes().isNotEmpty()) {
            val notes = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, dp(12), 0, 0) }
            labNotes().forEach { n ->
                val nr = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; setPadding(0, dp(2), 0, dp(2)) }
                nr.addView(View(this).apply {
                    setBackgroundColor(0xFF2A3346.toInt())
                }, LinearLayout.LayoutParams(dp(10), 1).apply { topMargin = dp(7); rightMargin = dp(8) })
                nr.addView(tv(n, 10f, C.DIM, mono()))
                notes.addView(nr)
            }
            pad.addView(notes)
        }

        // ---- status block ---------------------------------------------------
        val status = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rect(C.SURFACE, 12, C.LINE, 1)
            setPadding(dp(15), dp(14), dp(15), dp(14))
        }
        val statusTop = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        statusDot = dot(C.WARN, 7)
        statusTop.addView(statusDot)
        statusWord = tv("SCANNING", 13.5f, C.WARN, sans(700), spacing = 0.06f)
        statusTop.addView(statusWord, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { leftMargin = dp(9) })
        statusTop.addView(View(this), LinearLayout.LayoutParams(0, 1, 1f))
        statusCount = tv("—", 11f, C.TEXT_2, mono(true))
        statusTop.addView(statusCount)
        status.addView(statusTop)

        // segmented meter
        val meter = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rect(0xFF161C28.toInt(), 2)
            clipToOutline = true
            outlineProvider = android.view.ViewOutlineProvider.BACKGROUND
        }
        meterPass = View(this).apply { setBackgroundColor(C.OK) }
        meterFail = View(this).apply { setBackgroundColor(C.BAD) }
        meterErr = View(this).apply { setBackgroundColor(C.WARN) }
        meterEmpty = View(this).apply { setBackgroundColor(0xFF161C28.toInt()) }
        meter.addView(meterPass, LinearLayout.LayoutParams(0, MATCH_PARENT, 0f))
        meter.addView(meterFail, LinearLayout.LayoutParams(0, MATCH_PARENT, 0f))
        meter.addView(meterErr, LinearLayout.LayoutParams(0, MATCH_PARENT, 0f))
        meter.addView(meterEmpty, LinearLayout.LayoutParams(0, MATCH_PARENT, 1f))
        status.addView(meter, LinearLayout.LayoutParams(MATCH_PARENT, dp(4)).apply { topMargin = dp(13) })

        metaLine = tv("", 9.5f, C.DIM, mono())
        status.addView(metaLine, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(11) })
        pad.addView(status, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(18) })

        // ---- actions ---------------------------------------------------------
        val bar = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        scanBtn = tv("", 0f, 0)   // placeholder, replaced below
        val b1 = ghostButton("⟳", "rescan", C.ACCENT_2) { scan() }
        val b2 = ghostButton("⚑", "unlock flag", C.OK) { doReveal() }
        bar.addView(b1, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        bar.addView(b2, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        pad.addView(bar, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(10) })

        labAction()?.let { (glyph, label) ->
            lateinit var holder: LinearLayout
            val tint = labActionTint()
            val btn = ghostButton(glyph, label, tint) {
                val next = try { onLabAction() } catch (t: Throwable) { "error: $t" }
                ((holder.getChildAt(0) as LinearLayout).getChildAt(1) as TextView).text = next
                scan()
            }
            holder = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(btn, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
            }
            pad.addView(holder, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
                .apply { topMargin = dp(8) })
        }

        // ---- flag ------------------------------------------------------------
        flagBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rect(0x00000000, 9, 0xFF242D3E.toInt(), 1, dash = 4f)
            setPadding(dp(13), dp(11), dp(13), dp(11))
            gravity = Gravity.CENTER_VERTICAL
        }
        flagBox.addView(tv("⚑", 11f, C.DIM, mono()))
        flagText = tv("flag not requested", 10.5f, C.DIM, mono())
        flagBox.addView(flagText, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { leftMargin = dp(10) })
        pad.addView(flagBox, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(10) })

        // ---- section label ----------------------------------------------------
        val secRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        secRow.addView(tv("DETECTORS", 9.5f, C.DIM, mono(true), spacing = 0.18f))
        secRow.addView(View(this).apply { setBackgroundColor(C.LINE_SOFT) },
            LinearLayout.LayoutParams(0, 1, 1f).apply { leftMargin = dp(10) })
        pad.addView(secRow, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
            topMargin = dp(20); bottomMargin = dp(4)
        })

        root.addView(pad, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))

        // ---- probe list ---------------------------------------------------------
        listHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(listHost, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        }
        root.addView(scroll, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))

        setContentView(FrameLayout(this).apply {
            setBackgroundColor(C.BG)
            addView(root, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        })

        // targetSdk 35 is edge-to-edge by default; inset the chrome ourselves
        // rather than letting the title sit under the clock.
        root.setOnApplyWindowInsetsListener { _, insets ->
            val top: Int
            val bottom: Int
            if (Build.VERSION.SDK_INT >= 30) {
                val b = insets.getInsets(android.view.WindowInsets.Type.systemBars())
                top = b.top; bottom = b.bottom
            } else {
                @Suppress("DEPRECATION")
                top = insets.systemWindowInsetTop
                @Suppress("DEPRECATION")
                bottom = insets.systemWindowInsetBottom
            }
            pad.setPadding(dp(18), top + dp(14), dp(18), 0)
            bottomInset = bottom
            listHost.setPadding(0, 0, 0, bottom + dp(28))
            insets
        }
        root.requestApplyInsets()
        scan()

        // `adb shell am start ... --ez autoflag true` drives a headless run
        if (intent?.getBooleanExtra("autoflag", false) == true) {
            // late enough that app start-up transients (ART's verifier thread,
            // the :guard process coming up) have settled
            main.postDelayed({ doReveal() }, 6500)
        }
    }

    // =======================================================================
    protected fun scan() {
        setScanning(true)
        pool.execute {
            val t0 = System.nanoTime()
            val res = try { runProbes() } catch (t: Throwable) {
                listOf(ProbeResult("harness", "probe harness", Verdict.ERROR, t.toString()))
            }
            val wall = (System.nanoTime() - t0) / 1000
            main.post { setScanning(false); render(res, wall) }
        }
    }

    private fun setScanning(on: Boolean) {
        if (on) {
            statusWord.text = "SCANNING"
            statusWord.setTextColor(C.WARN)
            tintDot(C.WARN)
            statusCount.text = "···"
            pulse?.cancel()
            pulse = ValueAnimator.ofFloat(0.25f, 1f).apply {
                duration = 620
                repeatMode = ValueAnimator.REVERSE
                repeatCount = ValueAnimator.INFINITE
                addUpdateListener { statusDot.alpha = it.animatedValue as Float }
                start()
            }
        } else {
            pulse?.cancel(); pulse = null; statusDot.alpha = 1f
        }
    }

    private fun tintDot(color: Int) {
        statusDot.background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(color) }
    }

    private fun doReveal() {
        flagText.text = "deriving key from evidence state…"
        flagText.setTextColor(C.DIM)
        flagPool.execute {
            val s = try { revealFlag(lastResults) } catch (t: Throwable) { "error: $t" }
            main.post {
                val unlocked = s.startsWith("RASPLAB{")
                Log.i(TAG, "FLAG $labId :: $s")
                flagText.text = s
                flagText.setTextColor(if (unlocked) C.OK else C.WARN)
                flagBox.background = rect(
                    if (unlocked) 0x142EE6A8 else 0x00000000,
                    9,
                    if (unlocked) C.OK else 0xFF3A2E18.toInt(),
                    1,
                    dash = if (unlocked) 0f else 4f
                )
            }
        }
    }

    // =======================================================================
    private fun render(results: List<ProbeResult>, wallMicros: Long) {
        lastResults = results
        listHost.removeAllViews()

        val nPass = results.count { it.verdict == Verdict.CLEAN }
        val nFail = results.count { it.verdict == Verdict.DETECTED }
        val nErr = results.count { it.verdict == Verdict.ERROR }
        val nInfo = results.count { it.verdict == Verdict.INFO }

        if (nFail == 0) {
            statusWord.text = "CLEAN"; statusWord.setTextColor(C.OK); tintDot(C.OK)
        } else {
            statusWord.text = "INSTRUMENTED"; statusWord.setTextColor(C.BAD); tintDot(C.BAD)
        }
        statusCount.text = "$nFail HIT · $nPass PASS" + if (nErr > 0) " · $nErr ERR" else ""

        fun weigh(v: View, w: Int) {
            v.layoutParams = LinearLayout.LayoutParams(0, MATCH_PARENT, w.toFloat())
        }
        weigh(meterPass, nPass); weigh(meterFail, nFail); weigh(meterErr, nErr + nInfo)
        meterEmpty.layoutParams = LinearLayout.LayoutParams(0, MATCH_PARENT,
            if (results.isEmpty()) 1f else 0f)
        meterPass.requestLayout()

        val ms = wallMicros / 1000.0
        metaLine.text = buildString {
            append("pid "); append(android.os.Process.myPid())
            append("  ·  "); append(String.format("%.1f", ms)); append(" ms")
            append("  ·  "); append(results.size); append(" probes")
            if (nInfo > 0) { append("  ·  "); append(nInfo); append(" info") }
            append("  ·  "); append(Build.MODEL); append(" / api "); append(Build.VERSION.SDK_INT)
        }

        // headless trace: `adb logcat -s RASPLAB` gives the whole matrix without
        // a screenshot, which is how tools/run-matrix.sh collects evidence.
        Log.i(TAG, "=== $labId $labTitle | $nFail HIT $nPass PASS $nErr ERR $nInfo INFO | ${"%.1f".format(ms)}ms")
        results.forEach { r ->
            Log.i(TAG, "%-5s %-22s %s".format(r.verdict.tag(), r.id, r.name) + " :: " + r.detail)
        }

        results.forEachIndexed { i, r -> listHost.addView(probeRow(r, i)) }
        listHost.addView(View(this), LinearLayout.LayoutParams(MATCH_PARENT, dp(8)))
    }

    private fun probeRow(r: ProbeResult, index: Int): View {
        val tint = r.verdict.tint()

        val outer = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }

        // left accent rail
        outer.addView(View(this).apply {
            setBackgroundColor(if (r.verdict == Verdict.CLEAN) 0xFF1B2230.toInt() else tint)
        }, LinearLayout.LayoutParams(dp(2), MATCH_PARENT))

        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(18), dp(12))
            setBackgroundColor(if (index % 2 == 0) C.BG else 0xFF090C12.toInt())
        }

        // title line: [TAG] name .......... time
        val top = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        top.addView(tv(r.verdict.tag(), 9f, tint, mono(true), spacing = 0.1f).apply {
            background = rect(0x00000000, 3, (tint and 0x00FFFFFF) or 0x55000000, 1)
            setPadding(dp(5), dp(2), dp(5), dp(2))
        })
        top.addView(tv(r.name, 12.5f, C.TEXT, sans(600)),
            LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { leftMargin = dp(9) })
        if (r.micros > 0) {
            val t = if (r.micros >= 1000) "${r.micros / 1000}ms" else "${r.micros}µs"
            top.addView(tv(t, 10f, C.DIM, mono()))
        }
        body.addView(top)

        // meta line: id · bit
        val meta = StringBuilder(r.id)
        if (r.bit >= 0) meta.append("  ·  bit ").append(r.bit)
        body.addView(tv(meta, 10f, C.ACCENT, mono()).apply { setPadding(0, dp(5), 0, 0); alpha = 0.85f })

        // detail
        if (r.detail.isNotEmpty()) {
            val d = tv(r.detail, 10f, C.TEXT_2, mono()).apply {
                setPadding(dp(9), dp(7), dp(9), dp(7))
                setLineSpacing(dp(2).toFloat(), 1f)
                background = rect(0xFF0C1016.toInt(), 6, C.LINE_SOFT, 1)
            }
            // collapse long clean details, keep hits fully open
            val collapse = r.verdict == Verdict.CLEAN && r.detail.length > 86
            if (collapse) { d.maxLines = 1; d.ellipsize = android.text.TextUtils.TruncateAt.END }
            body.addView(d, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(8) })
            if (collapse) {
                pressable(body) {
                    if (d.maxLines == 1) { d.maxLines = 20; d.ellipsize = null }
                    else { d.maxLines = 1; d.ellipsize = android.text.TextUtils.TruncateAt.END }
                }
            }
        }

        outer.addView(body, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))

        val wrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        wrap.addView(outer, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        wrap.addView(hairline())
        return wrap
    }

    override fun onDestroy() {
        super.onDestroy()
        pulse?.cancel()
        pool.shutdownNow()
        flagPool.shutdownNow()
    }
}
