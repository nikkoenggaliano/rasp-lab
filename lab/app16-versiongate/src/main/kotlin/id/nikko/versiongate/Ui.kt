package id.nikko.versiongate

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.TextView

/** Palette. Named tokens so the screens stay consistent. */
object C {
    val bg       = Color.parseColor("#0B0D10")
    val card     = Color.parseColor("#14181D")
    val line     = Color.parseColor("#232A32")
    val ink      = Color.parseColor("#E8EDF2")
    val inkDim   = Color.parseColor("#8A95A1")
    val danger   = Color.parseColor("#FF5D5D")
    val ok       = Color.parseColor("#3DD68C")
}

fun Context.dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

fun Context.text(
    s: CharSequence,
    size: Float,
    color: Int = C.ink,
    mono: Boolean = false,
    bold: Boolean = false,
    letterSpace: Float = 0f
) = TextView(this).apply {
    text = s
    setTextColor(color)
    // DIP, not SP - the lab UI must not reflow when the device font scale changes
    setTextSize(TypedValue.COMPLEX_UNIT_DIP, size)
    typeface = when {
        mono -> Typeface.create(Typeface.MONOSPACE, if (bold) Typeface.BOLD else Typeface.NORMAL)
        bold -> Typeface.create("sans-serif-medium", Typeface.NORMAL)
        else -> Typeface.SANS_SERIF
    }
    if (letterSpace != 0f) setLetterSpacing(letterSpace)
}

fun Context.card(accent: Int): LinearLayout {
    val row = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        background = GradientDrawable().apply {
            setColor(C.card)
            cornerRadius = dp(14).toFloat()
            setStroke(dp(1), C.line)
        }
    }
    // left accent rail, instead of a coloured chip
    row.addView(View(this).apply {
        background = GradientDrawable().apply { setColor(accent) }
    }, LinearLayout.LayoutParams(dp(3), MATCH_PARENT).apply {
        topMargin = dp(10); bottomMargin = dp(10); leftMargin = dp(10)
    })
    return row
}

fun Context.ghostButton(label: String, accent: Int, onTap: () -> Unit) =
    text(label, 13f, accent, bold = true, letterSpace = 0.06f).apply {
        gravity = Gravity.CENTER
        setPadding(dp(18), dp(13), dp(18), dp(13))
        background = GradientDrawable().apply {
            setColor(Color.TRANSPARENT)
            cornerRadius = dp(10).toFloat()
            setStroke(dp(1), accent)
        }
        isClickable = true
        setOnClickListener { onTap() }
    }

fun Context.column(padding: Int = 22) = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setBackgroundColor(C.bg)
    setPadding(dp(padding), dp(padding), dp(padding), dp(padding))
    layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT)
}

fun LinearLayout.gap(px: Int) = addView(View(context), LinearLayout.LayoutParams(MATCH_PARENT, px))

fun LinearLayout.stack(v: View, topMargin: Int = 0) = addView(
    v, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { this.topMargin = topMargin }
)
