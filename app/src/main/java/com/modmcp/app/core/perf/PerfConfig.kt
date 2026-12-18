package com.modmcp.app.core.perf

import android.app.ActivityManager
import android.content.Context
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore

object PerfConfig {

    private val sharedPool: ExecutorService by lazy {
        val threads = (Runtime.getRuntime().availableProcessors().coerceAtLeast(2) * 2).coerceIn(4, 16)
        Executors.newFixedThreadPool(threads) { r ->
            Thread(r, "ModMCP-Worker").apply { isDaemon = true }
        }
    }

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

        val ioWorkers = if (lowMem || availMb < 350L) 2 else cores.coerceIn(2, 8)
        val heavyWorkers = when {
            lowMem || totalMb <= 3200L || availMb < 450L -> 2
            totalMb <= 6200L -> (cores / 2).coerceIn(2, 4)
            else -> (cores - 1).coerceIn(3, 6)
        }
        return Profile(cores, totalMb, availMb, lowMem, ioWorkers, heavyWorkers)
    }

    fun ioWorkerCount(): Int =
        Runtime.getRuntime().availableProcessors().coerceIn(2, 8)

    fun <T, R> mapParallel(items: List<T>, workers: Int, block: (T) -> R): List<R> {
        if (items.isEmpty()) return emptyList()
        if (items.size == 1 || workers <= 1) return items.map(block)
        val limit = minOf(workers, items.size)
        val gate = Semaphore(limit)
        val futures = items.map { item ->
            sharedPool.submit(Callable {
                gate.acquire()
                try {
                    block(item)
                } finally {
                    gate.release()
                }
            })
        }
        return futures.map { it.get() }
    }
}
