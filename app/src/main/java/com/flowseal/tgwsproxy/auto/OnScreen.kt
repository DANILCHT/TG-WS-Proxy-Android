package com.flowseal.tgwsproxy.auto

/** What the system tells about Telegram at the moment, see [TelegramWatch]. */
class OnScreen(
    /** Telegram has been on the screen since then (wall clock), null when it is not. */
    val telegramSince: Long? = null,

    /** When it was left the last time (wall clock), null if that is not known. */
    val telegramLeftAt: Long? = null,

    /** A call, music, live location...: Telegram needs the network although nobody sees it. */
    val busy: Boolean = false,

    /**
     * The screen is on and unlocked, yet none of this user's apps is on it. So
     * it shows an app of another profile, which can be a cloned Telegram.
     */
    val otherProfile: Boolean = false,
)
