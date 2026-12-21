package id.nikko.versiongate

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout

class MainActivity : Activity() {

    private val checker = VersionChecker()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        Log.i(TAG, "installed=${checker.getInstalledVersion()} " +
                   "required=${checker.getRequiredVersion()} " +
                   "updateRequired=${checker.isUpdateRequired()}")

        if (checker.isUpdateRequired()) {
            setContentView(lockedScreen())
            showUpdateModal()
        } else {
            setContentView(homeScreen())
        }
    }

    // ---------------------------------------------------------------- screens

    private fun lockedScreen(): View = column().apply {
        gravity = Gravity.CENTER_HORIZONTAL
        gap(dp(90))
        stack(text("VERSIONGATE", 11f, C.inkDim, bold = true, letterSpace = 0.22f).apply {
            gravity = Gravity.CENTER
        })
        stack(text("—", 40f, C.line).apply { gravity = Gravity.CENTER }, dp(26))
        stack(text("aplikasi terkunci", 13f, C.inkDim).apply { gravity = Gravity.CENTER }, dp(18))
    }

    private fun homeScreen(): View = column().apply {
        gap(dp(34))
        stack(text("● SESI AKTIF", 11f, C.ok, bold = true, letterSpace = 0.18f))
        stack(text("Kamu berhasil masuk", 26f, C.ink, bold = true), dp(12))

        stack(card(C.ok).apply {
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(16), dp(16), dp(16))
                addView(text("SALDO", 10f, C.inkDim, bold = true, letterSpace = 0.18f))
                addView(text("Rp 13.370.000", 24f, C.ink, mono = true, bold = true).apply {
                    setPadding(0, dp(6), 0, 0)
                })
            }, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        }, dp(26))

        stack(versionRow("terpasang", checker.getInstalledVersion(), C.ok), dp(14))
        stack(versionRow("diperlukan", checker.getRequiredVersion(), C.inkDim), dp(8))
    }

    private fun versionRow(label: String, value: Int, tint: Int) =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(
                text(label, 13f, C.inkDim),
                LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
            )
            addView(text("$value", 15f, tint, mono = true, bold = true))
        }

    // ----------------------------------------------------------------- modal

    private fun showUpdateModal() {
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(26), dp(24), dp(20))
            background = GradientDrawable().apply {
                setColor(C.card)
                cornerRadius = dp(20).toFloat()
                setStroke(dp(1), C.line)
            }

            addView(text("● PEMBARUAN WAJIB", 11f, C.danger, bold = true, letterSpace = 0.18f))
            addView(text("Versi aplikasi tertinggal", 22f, C.ink, bold = true).apply {
                setPadding(0, dp(12), 0, 0)
            })
            addView(
                text(
                    "Aplikasi tidak dapat digunakan sebelum diperbarui ke " +
                    "versi minimum yang ditetapkan server.",
                    14f, C.inkDim
                ).apply { setPadding(0, dp(10), 0, 0) }
            )

            addView(versionRow("terpasang", checker.getInstalledVersion(), C.danger).apply {
                setPadding(0, dp(22), 0, 0)
            })
            addView(versionRow("diperlukan", checker.getRequiredVersion(), C.ok).apply {
                setPadding(0, dp(8), 0, 0)
            })
        }

        val dialog = AlertDialog.Builder(this)
            .setView(body)
            .setCancelable(false)
            .create()

        body.addView(ghostButton("PERBARUI SEKARANG", C.danger) {
            // re-run the very same check, so a hook applied while the modal is
            // on screen also gets a chance to take effect
            if (checker.isUpdateRequired()) {
                Log.i(TAG, "retry: still behind (${checker.getInstalledVersion()})")
            } else {
                Log.i(TAG, "retry: gate passed, rendering home")
                dialog.dismiss()
                setContentView(homeScreen())
            }
        }.apply { setPadding(dp(18), dp(14), dp(18), dp(14)) },
            LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(26) })

        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.72f)
        }
        dialog.show()
    }

    private companion object {
        const val TAG = "VERSIONGATE"
    }
}
