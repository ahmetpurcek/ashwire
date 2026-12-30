import { createContext, useContext } from 'react';

export type DeviceTab = 'overview' | 'alerts' | 'packets' | 'ports' | 'policy' | 'history' | 'report';

/** Opens the device panel next to the current page, from any address on any screen. */
export const OpenDevice = createContext<(ip: string, tab?: DeviceTab) => void>(() => {});
export const useOpenDevice = () => useContext(OpenDevice);
