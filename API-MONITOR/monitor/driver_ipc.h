#pragma once

/*
 * driver_ipc.h — Driver service management and IOCTL listener thread.
 */

bool LoadDriverService();
bool ConnectToDriver();
void DriverListenerThreadProc();
