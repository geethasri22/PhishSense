import { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export const errorHandler = (err: Error, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof ZodError || err.name === 'ZodError') {
    res.status(400).json({
      success: false,
      error: 'Invalid request payload validation failed.',
      details: (err as ZodError).issues || [],
      timestamp: new Date().toISOString(),
    });
    return;
  }

  console.error('Unhandled Server Error:', err.message);

  res.status(500).json({
    success: false,
    error: 'Internal server error occurred.',
    timestamp: new Date().toISOString(),
  });
};
