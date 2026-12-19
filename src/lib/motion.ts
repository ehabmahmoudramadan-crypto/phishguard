import { useEffect, useRef, useState } from 'react'

/**
 * Count a number up when it appears. Reduced motion gets the final value on the
 * first frame instead of an animation, and the value is exposed as text either
 * way, so nothing is lost when the animation is skipped.
 */
export function useCountUp(target: number, durationMs = 620, decimals = 0): string {
  const [value, setValue] = useState(target)
  const frame = useRef<number | null>(null)
  const start = useRef<number | null>(null)

  useEffect(() => {
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (reduced || !Number.isFinite(target)) {
      setValue(target)
      return
    }
    setValue(0)
    const step = (timestamp: number) => {
      if (start.current === null) start.current = timestamp
      const progress = Math.min(1, (timestamp - start.current) / durationMs)
      // ease-out cubic: fast start, settles without overshoot
      const eased = 1 - Math.pow(1 - progress, 3)
      setValue(target * eased)
      if (progress < 1) frame.current = requestAnimationFrame(step)
    }
    frame.current = requestAnimationFrame(step)
    // Failsafe: if the frame loop never runs (throttled tab, headless render),
    // land on the real number instead of leaving a zero on screen.
    const failsafe = window.setTimeout(() => setValue(target), durationMs + 160)
    return () => {
      if (frame.current !== null) cancelAnimationFrame(frame.current)
      window.clearTimeout(failsafe)
      start.current = null
    }
  }, [target, durationMs])

  return value.toFixed(decimals)
}

/** Reveal an element once it is mounted, with an optional stagger delay. */
export function useReveal(delayMs = 0): { ref: React.RefObject<any>; className: string } {
  const ref = useRef<any>(null)
  const [shown, setShown] = useState(false)

  useEffect(() => {
    const node = ref.current
    if (!node) return
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (reduced) {
      setShown(true)
      return
    }
    const failsafe = window.setTimeout(() => setShown(true), 900)
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            window.setTimeout(() => setShown(true), delayMs)
            observer.disconnect()
          }
        }
      },
      { rootMargin: '0px 0px -8% 0px' },
    )
    observer.observe(node)
    return () => {
      window.clearTimeout(failsafe)
      observer.disconnect()
    }
  }, [delayMs])

  return { ref, className: shown ? 'reveal is-shown' : 'reveal' }
}

/** True when the user asked for reduced motion; used to skip SVG draw-ins. */
export function prefersReducedMotion(): boolean {
  return Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches)
}
