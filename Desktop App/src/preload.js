const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  isDesktop: true,
  getAppInfo: () => ipcRenderer.invoke('desktop:get-app-info'),
  getConfigStatus: () => ipcRenderer.invoke('desktop:get-config-status'),
  saveConfig: (payload) => ipcRenderer.invoke('desktop:save-config', payload),
  getBackendStatus: () => ipcRenderer.invoke('desktop:get-backend-status'),
  restartBackend: () => ipcRenderer.invoke('desktop:restart-backend'),
  checkNpcap: () => ipcRenderer.invoke('desktop:check-npcap'),
  openExternalUrl: (url) => ipcRenderer.invoke('desktop:open-external', url),
  selectPaths: (mode) => ipcRenderer.invoke('desktop:select-paths', mode),
  getBackgroundMonitoring: () => ipcRenderer.invoke('desktop:get-bg-monitoring'),
  setBackgroundMonitoring: (enabled) => ipcRenderer.invoke('desktop:set-bg-monitoring', enabled),
});
