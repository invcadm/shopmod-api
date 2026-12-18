() => {
  const mq = (q) => window.matchMedia ? window.matchMedia(q).matches : null;
  return {
    userAgent: navigator.userAgent,
    platform: navigator.platform,
    languages: navigator.languages || [],
    language: navigator.language,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    viewport: { width: window.innerWidth, height: window.innerHeight, dpr: window.devicePixelRatio },
    screen: {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      colorDepth: screen.colorDepth
    },
    touch: {
      maxTouchPoints: navigator.maxTouchPoints,
      ontouchstart: 'ontouchstart' in window,
      touchEventCtor: typeof TouchEvent,
      touchCtor: typeof Touch,
      coarsePointer: mq('(pointer: coarse)'),
      hoverNone: mq('(hover: none)')
    },
    uaData: navigator.userAgentData ? {
      brands: navigator.userAgentData.brands,
      mobile: navigator.userAgentData.mobile,
      platform: navigator.userAgentData.platform
    } : null,
    hardware: {
      hardwareConcurrency: navigator.hardwareConcurrency,
      deviceMemory: navigator.deviceMemory
    }
  };
}
