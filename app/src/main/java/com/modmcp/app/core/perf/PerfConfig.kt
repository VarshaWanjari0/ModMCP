package com.modmcp.app.core.perf

import android.app.ActivityManager
import android.content.Context
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

object PerfConfig {

    data class Profile(
        val cpuCores: Int,
        val totalRamMb: Long,
        val availRamMb: Long,
        val lowMemory: Boolean,
        val ioWorkers: Int,
        val heavyWorkers: Int
    ) {
        fun summary(): String =
            "$cpuCores cores • ${availRamMb}MB/${totalRamMb}MB free → $heavyWorkers heavy / $ioWorkers I/O"
    }

    fun profile(context: Context): Profile {
        val cores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(memInfo)

        val totalMb = (memInfo.totalMem / (1024L * 1024L)).coerceAtLeast(1024L)
        val availMb = (memInfo.availMem / (1024L * 1024L)).coerceAtLeast(256L)
        val lowMem = memInfo.lowMemory

        val ioWorkers = if (lowMem || availMb < 350L) 2 else cores.coerceIn(2, 6)
        val heavyWorkers = when {
            lowMem || totalMb <= 3200L || availMb < 450L -> 2
            totalMb <= 6200L -> (cores / 2).coerceIn(2, 4)
            else -> (cores - 1).coerceIn(3, 6)
        }
        return Profile(cores, totalMb, availMb, lowMem, ioWorkers, heavyWorkers)
    }

    fun <T, R> mapParallel(items: List<T>, workers: Int, block: (T) -> R): List<R> {
        if (items.isEmpty()) return emptyList()
        if (items.size == 1 || workers <= 1) return items.map(block)
        val executor: ExecutorService = Executors.newFixedThreadPool(minOf(workers, items.size))
        return try {
            executor.invokeAll(items.map { item -> Callable { block(item) } }).map { it.get() }
        } finally {
            executor.shutdownNow()
        }
    }
}
