package com.follow.clash.service.models

data class NotificationParams(
    val title: String = "FlClash-385",
    val stopText: String = "STOP",
    val onlyStatisticsProxy: Boolean = false,
    val showStopAction: Boolean = true,
)
